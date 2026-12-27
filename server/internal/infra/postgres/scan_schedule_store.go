package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The scan scheduler's storage (docs/architecture/scan-lifecycle.md,
// "Scheduling an occurrence").

var _ scan.ScheduleStore = (*ScanRepository)(nil)

// scheduleWatchLease is the controller_leases row that says since when a scan
// scheduler has been running. It is shared by the replicas, not exclusive.
const scheduleWatchLease = "scan-schedule-watch"

// scheduleWatchEndedSQL is true when the stored watch is over (every replica
// was silent for longer than the gap) or cannot be real: a watch that starts in
// the future would count every occurrence as missed.
var scheduleWatchEndedSQL = `(controller_leases.expires_at < NOW() OR ` + impossibleLeaseSQL + `)`

// WatchSchedule implements scan.ScheduleStore. The row's acquired_at is the
// start of the current watch: it moves only when that watch ended
// (scheduleWatchEndedSQL).
func (r *ScanRepository) WatchSchedule(ctx context.Context, holder string, gap time.Duration) (time.Time, error) {
	var since time.Time
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO controller_leases (name, holder, epoch, expires_at, acquired_at)
		VALUES ($1, $2, 1, NOW() + make_interval(secs => $3), NOW())
		ON CONFLICT (name) DO UPDATE
		SET holder = EXCLUDED.holder,
		    epoch = controller_leases.epoch + CASE WHEN `+scheduleWatchEndedSQL+` THEN 1 ELSE 0 END,
		    acquired_at = CASE WHEN `+scheduleWatchEndedSQL+` THEN NOW() ELSE controller_leases.acquired_at END,
		    expires_at = EXCLUDED.expires_at
		RETURNING acquired_at`,
		scheduleWatchLease, holder, gap.Seconds()).Scan(&since)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to record the schedule watch: %w", err)
	}
	return since, nil
}

// claimDueScansSQL claims the oldest due scan of each of the next $3
// organizations, in id order; %s bounds the organization id by the cursor $1.
//
// The rows are locked one organization at a time as the outer LIMIT pulls
// them, so no more scans are locked than claimed, and only for this
// statement. SKIP LOCKED makes replicas pass over each other's rows. A row
// another replica claimed after this statement began is read again once it is
// locked, and dropped, since its claim is then live.
//
// The manual test is written so that it does not match the predicate of the
// indexes on next_run_at alone. The planner would pick those when there are
// few organizations, and an organization with nothing due would then read
// everybody else's backlog; idx_scans_due_per_tenant reads only its own.
const claimDueScansSQL = `
	WITH picked AS (
		SELECT due.id, org.active_since
		FROM (
			SELECT id, active_since FROM tenants
			WHERE status = 'active' AND id %s $1
			ORDER BY id
		) org
		CROSS JOIN LATERAL (
			SELECT s.id FROM scans s
			WHERE s.tenant_id = org.id
			  AND s.status = 'active'
			  AND (s.schedule_type = 'manual') IS FALSE
			  AND s.next_run_at IS NOT NULL
			  AND s.next_run_at <= $2
			  AND (s.schedule_claim_for IS DISTINCT FROM s.next_run_at
			       OR s.schedule_claim_until IS NULL
			       OR s.schedule_claim_until <= NOW())
			ORDER BY s.next_run_at
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		) due
		LIMIT $3
	)
	UPDATE scans
	SET schedule_claim_attempts = CASE WHEN scans.schedule_claim_for = scans.next_run_at
	                                   THEN scans.schedule_claim_attempts + 1 ELSE 1 END,
	    schedule_claim_for = scans.next_run_at,
	    schedule_claim_until = NOW() + make_interval(secs => $4)
	FROM picked
	WHERE scans.id = picked.id
	RETURNING scans.id, scans.tenant_id, scans.next_run_at, scans.schedule_claim_until,
	          scans.schedule_claim_attempts, picked.active_since,
	          EXISTS (SELECT 1 FROM scan_runs r
	                  WHERE r.scan_id = scans.id AND r.scheduled_for = scans.next_run_at)`

// ClaimDueScans implements scan.ScheduleStore: first the organizations behind
// the cursor, then from the start up to it.
func (r *ScanRepository) ClaimDueScans(ctx context.Context, req scan.ScheduleClaimRequest) ([]scan.ScheduleClaim, error) {
	if req.Limit <= 0 {
		return nil, nil
	}
	claims, err := r.claimDueScans(ctx, ">", req, req.Limit)
	if err != nil {
		return nil, err
	}
	if len(claims) < req.Limit {
		more, err := r.claimDueScans(ctx, "<=", req, req.Limit-len(claims))
		if err != nil {
			// The first part is claimed already: hand it out. What failed
			// is due at the next claim.
			if len(claims) > 0 {
				return claims, nil //nolint:nilerr // the claims in hand must not be dropped
			}
			return nil, err
		}
		claims = append(claims, more...)
	}
	return claims, nil
}

func (r *ScanRepository) claimDueScans(ctx context.Context, side string, req scan.ScheduleClaimRequest, limit int) ([]scan.ScheduleClaim, error) {
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(claimDueScansSQL, side),
		req.After.String(), req.Now, limit, req.Lease.Seconds())
	if err != nil {
		return nil, fmt.Errorf("failed to claim due scans: %w", err)
	}
	defer rows.Close()

	var out []scan.ScheduleClaim
	for rows.Next() {
		var (
			c            scan.ScheduleClaim
			id, tenantID string
			occurrence   sql.NullTime
			until        sql.NullTime
			activeSince  sql.NullTime
		)
		if err := rows.Scan(&id, &tenantID, &occurrence, &until, &c.Attempt, &activeSince, &c.HasRun); err != nil {
			return nil, fmt.Errorf("failed to read a schedule claim: %w", err)
		}
		if c.ScanID, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		if c.TenantID, err = shared.IDFromString(tenantID); err != nil {
			return nil, err
		}
		c.Occurrence, c.Until = occurrence.Time, until.Time
		if activeSince.Valid {
			c.ActiveSince = &activeSince.Time
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to claim due scans: %w", err)
	}
	return out, nil
}

// heldClaimSQL holds while the claim ($1 scan, $2 organization, $3
// occurrence, $4 until) is still the caller's and the scan still waits on
// that occurrence.
const heldClaimSQL = `id = $1 AND tenant_id = $2 AND next_run_at = $3
	AND schedule_claim_for = $3 AND schedule_claim_until = $4`

// settleClaim runs one compare-and-set on a claim. args follow $1 to $4.
func (r *ScanRepository) settleClaim(ctx context.Context, what, query string, c scan.ScheduleClaim, args ...any) (bool, error) {
	all := append([]any{c.ScanID.String(), c.TenantID.String(), c.Occurrence, c.Until}, args...)
	res, err := r.db.ExecContext(ctx, query, all...)
	if err != nil {
		return false, fmt.Errorf("failed to %s of scan %s: %w", what, c.ScanID, err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// AdvanceServed implements scan.ScheduleStore.
func (r *ScanRepository) AdvanceServed(ctx context.Context, c scan.ScheduleClaim, next *time.Time) (bool, error) {
	var served bool
	err := r.db.QueryRowContext(ctx, `
		WITH served AS (
			SELECT 1 FROM scan_runs WHERE scan_id = $1 AND tenant_id = $2 AND scheduled_for = $3
		), moved AS (
			UPDATE scans SET next_run_at = $4, updated_at = NOW()
			WHERE id = $1 AND tenant_id = $2 AND next_run_at = $3 AND EXISTS (SELECT 1 FROM served)
		)
		SELECT EXISTS (SELECT 1 FROM served)`,
		c.ScanID.String(), c.TenantID.String(), c.Occurrence, nullTime(next)).Scan(&served)
	if err != nil {
		return false, fmt.Errorf("failed to advance the schedule of scan %s: %w", c.ScanID, err)
	}
	return served, nil
}

// SkipOccurrence implements scan.ScheduleStore.
func (r *ScanRepository) SkipOccurrence(ctx context.Context, c scan.ScheduleClaim, next *time.Time) (bool, error) {
	return r.settleClaim(ctx, "skip an occurrence",
		`UPDATE scans SET next_run_at = $5, updated_at = NOW() WHERE `+heldClaimSQL, c, nullTime(next))
}

// MissOccurrence implements scan.ScheduleStore.
func (r *ScanRepository) MissOccurrence(ctx context.Context, c scan.ScheduleClaim, next *time.Time, reason string) (bool, error) {
	return r.settleClaim(ctx, "record a missed occurrence",
		`UPDATE scans SET next_run_at = $5, last_missed_at = $3, last_missed_reason = $6, updated_at = NOW()
		 WHERE `+heldClaimSQL, c, nullTime(next), reason)
}

// RetryOccurrence implements scan.ScheduleStore.
func (r *ScanRepository) RetryOccurrence(ctx context.Context, c scan.ScheduleClaim, delay time.Duration) (bool, error) {
	return r.settleClaim(ctx, "postpone an occurrence",
		`UPDATE scans SET schedule_claim_until = NOW() + make_interval(secs => $5) WHERE `+heldClaimSQL, c, delay.Seconds())
}

// ReleaseOccurrence implements scan.ScheduleStore.
func (r *ScanRepository) ReleaseOccurrence(ctx context.Context, c scan.ScheduleClaim) (bool, error) {
	return r.settleClaim(ctx, "release an occurrence",
		`UPDATE scans SET schedule_claim_until = NOW(),
		        schedule_claim_attempts = GREATEST(schedule_claim_attempts - 1, 0)
		 WHERE `+heldClaimSQL, c)
}
