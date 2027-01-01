package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	sladom "github.com/openctemio/openctem/server/pkg/domain/sla"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// FindingSLARestartRepository writes the fresh SLA deadline a regression gets
// (RFC-039 D2).
type FindingSLARestartRepository struct {
	db *DB
}

// NewFindingSLARestartRepository creates the repository.
func NewFindingSLARestartRepository(db *DB) *FindingSLARestartRepository {
	return &FindingSLARestartRepository{db: db}
}

// openStatusesForSLA are the statuses whose SLA clock runs.
var openStatusesForSLA = []string{"new", "confirmed", "in_progress", "fix_applied"} //nolint:gochecknoglobals // static list

// LoadRegressionCandidates returns the tenant's open findings among ids.
func (r *FindingSLARestartRepository) LoadRegressionCandidates(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]sladom.RegressionCandidate, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	strs := make([]string, 0, len(ids))
	for _, id := range ids {
		strs = append(strs, id.String())
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, asset_id, COALESCE(priority_class, ''), severity, sla_deadline, COALESCE(sla_status, ''), practice, COALESCE(is_in_kev, FALSE)
		FROM findings
		WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND status = ANY($3)`,
		tenantID.String(), pq.Array(strs), pq.Array(openStatusesForSLA))
	if err != nil {
		return nil, fmt.Errorf("load regression candidates: %w", err)
	}
	defer rows.Close()
	out := make([]sladom.RegressionCandidate, 0, len(ids))
	for rows.Next() {
		var (
			idStr    string
			assetID  sql.NullString
			c        sladom.RegressionCandidate
			deadline sql.NullTime
		)
		if err := rows.Scan(&idStr, &assetID, &c.PriorityClass, &c.Severity, &deadline, &c.SLAStatus, &c.Practice, &c.InKEV); err != nil {
			return nil, fmt.Errorf("scan regression candidate: %w", err)
		}
		id, err := shared.IDFromString(idStr)
		if err != nil {
			continue
		}
		c.FindingID = id
		if assetID.Valid {
			c.AssetID, _ = shared.IDFromString(assetID.String)
		}
		if deadline.Valid {
			d := deadline.Time
			c.SLADeadline = &d
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RestartSLA writes the new deadline, the clock start and the sla_restarted
// activity together, only while the finding is still open and only once per
// reopen: a clock that started after the last reopen (a scan and a retest
// both reporting the same regression) is not extended again.
func (r *FindingSLARestartRepository) RestartSLA(ctx context.Context, tenantID shared.ID, rs sladom.RegressionRestart) (bool, error) {
	changes := map[string]any{
		"reason":              sladom.RegressionRestartReason,
		"trigger":             rs.Trigger,
		"sla_deadline":        rs.Deadline.UTC().Format(time.RFC3339),
		"restarted_at":        rs.RestartedAt.UTC().Format(time.RFC3339),
		"previous_sla_status": rs.PreviousStatus,
	}
	if rs.PreviousDeadline != nil {
		changes["previous_sla_deadline"] = rs.PreviousDeadline.UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(changes)
	if err != nil {
		return false, fmt.Errorf("marshal sla restart: %w", err)
	}
	wrote := false
	err = r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := markSLARestart(ctx, tx); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE findings SET sla_deadline = $3, sla_status = 'on_track', sla_kev_capped = $5, sla_started_at = NOW(), updated_at = NOW()
			WHERE tenant_id = $1 AND id = $2 AND status = ANY($4)
			  AND (sla_started_at IS NULL OR last_reopened_at IS NULL OR sla_started_at < last_reopened_at)`,
			tenantID.String(), rs.FindingID.String(), rs.Deadline, pq.Array(openStatusesForSLA), rs.KEVCapped)
		if err != nil {
			return fmt.Errorf("restart sla: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, created_at)
			VALUES ($1, $2, $3, $4, 'system', $5, $6, 'auto', NOW())`,
			shared.NewID().String(), tenantID.String(), rs.FindingID.String(),
			string(vulnerability.ActivitySLARestarted), "system: "+rs.Trigger, raw); err != nil {
			return fmt.Errorf("record sla restart: %w", err)
		}
		wrote = true
		return nil
	})
	return wrote, err
}

// markSLARestart marks the transaction as one that starts a new SLA clock on
// purpose, so trg_findings_sla_deadline_guard lets it move an open finding's
// deadline later. Only the regression restart and the acceptance expiry call
// it; every other writer stays tighten-only. SET LOCAL ends with the
// transaction.
func markSLARestart(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SET LOCAL openctem.sla_restart = on`); err != nil {
		return fmt.Errorf("mark sla restart: %w", err)
	}
	return nil
}

// SLAClock reads when a finding's SLA clock started, its latest reopen and
// its regression restarts. Tenant-scoped; shared.ErrNotFound when the
// finding is not in the tenant.
func (r *FindingSLARestartRepository) SLAClock(ctx context.Context, tenantID, findingID shared.ID) (sladom.Clock, error) {
	var (
		c       sladom.Clock
		started sql.NullTime
		reopen  sql.NullTime
		trigger sql.NullString
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT f.sla_started_at, f.last_reopened_at,
		       (SELECT COUNT(*) FROM finding_activities a
		         WHERE a.tenant_id = f.tenant_id AND a.finding_id = f.id AND a.activity_type = $3),
		       (SELECT a.changes->>'trigger' FROM finding_activities a
		         WHERE a.tenant_id = f.tenant_id AND a.finding_id = f.id AND a.activity_type = $3
		         ORDER BY a.created_at DESC LIMIT 1)
		FROM findings f WHERE f.tenant_id = $1 AND f.id = $2`,
		tenantID.String(), findingID.String(), string(vulnerability.ActivitySLARestarted),
	).Scan(&started, &reopen, &c.Restarts, &trigger)
	if errors.Is(err, sql.ErrNoRows) {
		return c, shared.ErrNotFound
	}
	if err != nil {
		return c, fmt.Errorf("read sla clock: %w", err)
	}
	if started.Valid {
		t := started.Time
		c.StartedAt = &t
	}
	if reopen.Valid {
		t := reopen.Time
		c.LastReopenedAt = &t
	}
	c.LastRestartTrigger = trigger.String
	c.Correction, err = r.slaCorrection(ctx, tenantID, findingID)
	return c, err
}

// slaCorrection reads the correction in force: the latest correction or revert
// entry of the finding, when that is a correction.
func (r *FindingSLARestartRepository) slaCorrection(ctx context.Context, tenantID, findingID shared.ID) (*sladom.Correction, error) {
	var (
		reason, bug, from, to string
		at                    time.Time
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT changes->>'reason', COALESCE(changes->>'bug', ''),
		       COALESCE(changes->>'previous_sla_deadline', ''), COALESCE(changes->>'sla_deadline', ''), created_at
		  FROM finding_activities
		 WHERE tenant_id = $1 AND finding_id = $2 AND activity_type = $3 AND changes->>'reason' IN ($4, $5)
		 ORDER BY created_at DESC LIMIT 1`,
		tenantID.String(), findingID.String(), string(vulnerability.ActivitySLARebaselined),
		sladom.ReasonPlatformCorrection, sladom.ReasonPlatformCorrectionReverted,
	).Scan(&reason, &bug, &from, &to, &at)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && reason != sladom.ReasonPlatformCorrection) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read sla correction: %w", err)
	}
	c := &sladom.Correction{Bug: bug, At: at}
	if c.From, err = time.Parse(time.RFC3339, from); err != nil {
		return nil, fmt.Errorf("read sla correction: %w", err)
	}
	if c.To, err = time.Parse(time.RFC3339, to); err != nil {
		return nil, fmt.Errorf("read sla correction: %w", err)
	}
	return c, nil
}
