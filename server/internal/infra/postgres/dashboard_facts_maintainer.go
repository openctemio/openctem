package postgres

// Dashboard facts maintainer storage (docs/architecture/dashboards.md,
// "Facts maintainer"): the dirty-queue claim, full runs with drift
// detection, age-band marking, F2 partition upkeep and the rebuild request.
// The per-tenant methods take the tenant from the caller; the methods that
// work across tenants end in ForPlatform and are called only by the
// controllers.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/dashboardfact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// maxDashboardClaim bounds one claim of the dirty queue.
const maxDashboardClaim = 5000

func requireFactTenant(tenantID shared.ID) error {
	if tenantID.IsZero() {
		return fmt.Errorf("%w: tenant id is required", shared.ErrValidation)
	}
	return nil
}

// ProcessDirty claims up to c.Limit dirty rows of one lane of the tenant
// (parked assets excluded), recomputes the marked assets and deletes exactly
// the claimed rows of the assets it did, all in one transaction
// (dash_process_dirty). After two fifths of bound it starts no further asset
// (DirtyBatch.More), so a full claim keeps what it did. The statement stops at
// bound and a lock wait at min(bound, maxDashboardLockWait); either one
// returns a *dashboardfact.BoundError after the rollback, so the caller can
// shrink the claim or park the asset instead of claiming the same rows
// again. bound must be shorter than ctx's deadline, so the database stops
// the statement before the context cancels it.
func (r *DashboardFactsRepository) ProcessDirty(ctx context.Context, tenantID shared.ID, c dashboardfact.DirtyClaim, bound time.Duration) (dashboardfact.DirtyBatch, error) {
	var b dashboardfact.DirtyBatch
	if err := requireFactTenant(tenantID); err != nil {
		return b, err
	}
	limit, lanes := min(max(c.Limit, 1), maxDashboardClaim), max(c.Lanes, 1)
	var oldest sql.NullTime
	err := withFactBound(ctx, r.db.DB, bound, func(tx *sql.Tx) error {
		// Nothing is claimed from an organization somebody is deleting
		// (organization_delete_lock.go).
		if ok, err := shareOrganization(ctx, tx, tenantID.String()); err != nil || !ok {
			return err
		}
		return tx.QueryRowContext(ctx,
			`SELECT claimed, assets, recomputed, changed, oldest_marked_at, more
			 FROM dash_process_dirty($1, $2, $3, $4, make_interval(secs => $5))`,
			tenantID.String(), limit, c.Lane, lanes, (bound*2/5).Seconds()).
			Scan(&b.Claimed, &b.Assets, &b.Recomputed, &b.Changed, &oldest, &b.More)
	})
	if err != nil {
		return dashboardfact.DirtyBatch{}, fmt.Errorf("process dashboard dirty queue: %w", err)
	}
	if oldest.Valid {
		b.OldestMarkedAt = oldest.Time
	}
	return b, nil
}

// OldestDirtyAsset is the asset of the oldest unparked mark of a lane: what a
// claim of one row takes. It can be DashboardNoAssetID, the mark of the findings
// without an asset; ok alone says whether there is a mark.
func (r *DashboardFactsRepository) OldestDirtyAsset(ctx context.Context, tenantID shared.ID, c dashboardfact.DirtyClaim) (shared.ID, bool, error) {
	if err := requireFactTenant(tenantID); err != nil {
		return shared.ID{}, false, err
	}
	var id string
	err := r.db.QueryRowContext(ctx, `
		SELECT d.asset_id FROM dash_dirty_assets d
		WHERE d.tenant_id = $1 AND (hashtextextended(d.asset_id::text, 0) & 1073741823) % $3 = $2
		  AND NOT EXISTS (SELECT 1 FROM dash_dirty_parked p
		                  WHERE p.tenant_id = d.tenant_id AND p.asset_id = d.asset_id)
		ORDER BY d.id
		LIMIT 1`, tenantID.String(), c.Lane, max(c.Lanes, 1)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return shared.ID{}, false, nil
	}
	if err != nil {
		return shared.ID{}, false, fmt.Errorf("oldest dashboard change: %w", err)
	}
	asset, err := shared.IDFromString(id)
	return asset, err == nil, err
}

// ParkDirty parks assetID of the tenant's queue: its marks wait outside the
// queue until the returned retry time, which doubles with every attempt
// (dash_park_dirty). The asset is always the one named, DashboardNoAssetID
// included: the caller knows which claim stopped, and the oldest mark of the
// tenant may be of another lane.
func (r *DashboardFactsRepository) ParkDirty(ctx context.Context, tenantID, assetID shared.ID, reason string) (p dashboardfact.ParkedAsset, ok bool, err error) {
	if err := requireFactTenant(tenantID); err != nil {
		return p, false, err
	}
	if reason != dashboardfact.BoundStatementTimeout && reason != dashboardfact.BoundLockTimeout {
		return p, false, fmt.Errorf("%w: unknown park reason", shared.ErrValidation)
	}
	var id string
	err = r.db.QueryRowContext(ctx,
		`SELECT asset_id, attempts, retry_after FROM dash_park_dirty($1, $2, $3)`,
		tenantID.String(), assetID.String(), reason).Scan(&id, &p.Attempts, &p.RetryAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return p, false, nil
	}
	if err != nil {
		return p, false, fmt.Errorf("park dashboard change: %w", err)
	}
	if p.AssetID, err = shared.IDFromString(id); err != nil {
		return p, false, err
	}
	p.TenantID = tenantID
	return p, true, nil
}

// ParkedDueForPlatform lists the parked assets whose retry time has come,
// longest waiting first.
func (r *DashboardFactsRepository) ParkedDueForPlatform(ctx context.Context, limit int) ([]dashboardfact.ParkedAsset, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT tenant_id, asset_id, attempts, retry_after FROM dash_dirty_parked
		WHERE retry_after <= now()
		ORDER BY retry_after, tenant_id, asset_id
		LIMIT $1`, max(limit, 1))
	if err != nil {
		return nil, fmt.Errorf("list parked dashboard changes: %w", err)
	}
	defer rows.Close()
	var out []dashboardfact.ParkedAsset
	for rows.Next() {
		var tid, aid string
		var p dashboardfact.ParkedAsset
		if err := rows.Scan(&tid, &aid, &p.Attempts, &p.RetryAfter); err != nil {
			return nil, err
		}
		if p.TenantID, err = shared.IDFromString(tid); err != nil {
			return nil, err
		}
		if p.AssetID, err = shared.IDFromString(aid); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ProcessParked processes every mark of one parked asset (DashboardNoAssetID:
// of the findings without one) and unparks it in
// one transaction (dash_process_parked), bounded like ProcessDirty. It
// returns the marks processed.
func (r *DashboardFactsRepository) ProcessParked(ctx context.Context, tenantID, assetID shared.ID, bound time.Duration) (int, error) {
	if err := requireFactTenant(tenantID); err != nil {
		return 0, err
	}
	var claimed, changed int
	err := withFactBound(ctx, r.db.DB, bound, func(tx *sql.Tx) error {
		if ok, err := shareOrganization(ctx, tx, tenantID.String()); err != nil || !ok {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT claimed, changed FROM dash_process_parked($1, $2)`,
			tenantID.String(), assetID.String()).Scan(&claimed, &changed)
	})
	if err != nil {
		return 0, fmt.Errorf("process parked dashboard change: %w", err)
	}
	return claimed, nil
}

// maxDashboardLockWait bounds a wait for a lock inside a queue claim (the
// per-asset lock a full run step may hold): a claim that waits longer stops
// as lock_timeout instead of spending its whole bound waiting.
const maxDashboardLockWait = 2 * time.Second

// withFactBound runs fn in one transaction whose statements stop at bound
// and whose lock waits stop at min(bound, maxDashboardLockWait). A stop by
// either timeout is returned as a *dashboardfact.BoundError; a stop because
// ctx ended is returned as is.
func withFactBound(ctx context.Context, db *sql.DB, bound time.Duration, fn func(tx *sql.Tx) error) error {
	if bound < minDashboardBound {
		return fmt.Errorf("%w: bound %s is below %s", shared.ErrValidation, bound, minDashboardBound)
	}
	err := withStatementTimeout(ctx, db, bound, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL lock_timeout = %d",
			min(bound, maxDashboardLockWait).Milliseconds())); err != nil {
			return fmt.Errorf("set lock timeout: %w", err)
		}
		return fn(tx)
	})
	if err == nil || ctx.Err() != nil {
		return err
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch {
		case pqErr.Code == "55P03":
			return &dashboardfact.BoundError{Reason: dashboardfact.BoundLockTimeout, Err: err}
		case pqErr.Code == "57014" && strings.Contains(pqErr.Message, "statement timeout"):
			return &dashboardfact.BoundError{Reason: dashboardfact.BoundStatementTimeout, Err: err}
		}
	}
	return err
}

// minDashboardBound is the shortest bound a claim may run with.
const minDashboardBound = 100 * time.Millisecond

// TenantsWithDirtyForPlatform lists the tenants that have unprocessed change
// marks, in tenant id order (the controller rotates through them).
func (r *DashboardFactsRepository) TenantsWithDirtyForPlatform(ctx context.Context, limit int) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT DISTINCT tenant_id FROM dash_dirty_assets ORDER BY tenant_id LIMIT $1`, max(limit, 1))
	if err != nil {
		return nil, fmt.Errorf("list tenants with dashboard changes: %w", err)
	}
	defer rows.Close()
	return scanFactIDs(rows)
}

// QueueStatsForPlatform returns the dirty queue's claimable size and the
// time of its oldest claimable mark, and the parked assets, for the lag,
// depth and parked metrics.
func (r *DashboardFactsRepository) QueueStatsForPlatform(ctx context.Context) (dashboardfact.QueueStats, error) {
	var st dashboardfact.QueueStats
	var oldest, parkedOldest sql.NullTime
	if err := r.db.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM dash_dirty_assets d
		        WHERE NOT EXISTS (SELECT 1 FROM dash_dirty_parked p
		                          WHERE p.tenant_id = d.tenant_id AND p.asset_id = d.asset_id)),
		       (SELECT min(d.marked_at) FROM dash_dirty_assets d
		        WHERE NOT EXISTS (SELECT 1 FROM dash_dirty_parked p
		                          WHERE p.tenant_id = d.tenant_id AND p.asset_id = d.asset_id)),
		       (SELECT count(*) FROM dash_dirty_parked),
		       (SELECT min(parked_at) FROM dash_dirty_parked)`).
		Scan(&st.Depth, &oldest, &st.Parked, &parkedOldest); err != nil {
		return st, fmt.Errorf("dashboard dirty queue stats: %w", err)
	}
	if oldest.Valid {
		st.Oldest = oldest.Time
	}
	if parkedOldest.Valid {
		st.ParkedOldest = parkedOldest.Time
	}
	return st, nil
}

// PendingRunsForPlatform lists tenants whose facts need a full run, most
// urgent first: runs in progress, then requested rebuilds, then tenants never
// built, then tenants not reconciled for nightlyEvery (least recently
// reconciled first). A reconciliation stamped in the future does not count.
func (r *DashboardFactsRepository) PendingRunsForPlatform(ctx context.Context, nightlyEvery time.Duration, limit int) ([]dashboardfact.PendingRun, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, kind, in_progress FROM (
			SELECT t.id,
			       CASE
			           WHEN s.run_kind IS NOT NULL THEN s.run_kind
			           WHEN s.rebuild_requested_at > COALESCE(s.run_started_at, '-infinity'::timestamptz) THEN 'requested'
			           WHEN s.rebuilt_at IS NULL THEN 'initial'
			           WHEN COALESCE(s.reconciled_at, s.rebuilt_at) < now() - make_interval(secs => $1)
			                OR `+stampedInFutureSQL("COALESCE(s.reconciled_at, s.rebuilt_at)")+` THEN 'nightly'
			       END AS kind,
			       s.run_kind IS NOT NULL AS in_progress,
			       COALESCE(s.reconciled_at, s.rebuilt_at) AS last_run
			FROM tenants t
			LEFT JOIN dash_fact_status s ON s.tenant_id = t.id
			-- The all-zero row is the platform's system tenant: it owns no
			-- facts and fails the tenant check, so it never gets a run.
			WHERE t.id <> '00000000-0000-0000-0000-000000000000'
		) p
		WHERE kind IS NOT NULL
		ORDER BY in_progress DESC,
		         CASE kind WHEN 'requested' THEN 0 WHEN 'initial' THEN 1 ELSE 2 END,
		         last_run NULLS FIRST, id
		LIMIT $2`, nightlyEvery.Seconds(), max(limit, 1))
	if err != nil {
		return nil, fmt.Errorf("list pending dashboard fact runs: %w", err)
	}
	defer rows.Close()
	var out []dashboardfact.PendingRun
	for rows.Next() {
		var p dashboardfact.PendingRun
		var id, kind string
		if err := rows.Scan(&id, &kind, &p.InProgress); err != nil {
			return nil, err
		}
		tid, err := shared.IDFromString(id)
		if err != nil {
			return nil, err
		}
		p.TenantID, p.Kind = tid, dashboardfact.RunKind(kind)
		out = append(out, p)
	}
	return out, rows.Err()
}

// StartRun begins a full run of the tenant's facts (cursor at the start,
// drift zero) unless one is already in progress. It reports whether it
// started one.
func (r *DashboardFactsRepository) StartRun(ctx context.Context, tenantID shared.ID, kind dashboardfact.RunKind) (bool, error) {
	if err := requireFactTenant(tenantID); err != nil {
		return false, err
	}
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO dash_fact_status AS s (tenant_id, run_kind, run_started_at, run_cursor, run_drift)
		VALUES ($1, $2, now(), NULL, 0)
		ON CONFLICT (tenant_id) DO UPDATE
		    SET run_kind = EXCLUDED.run_kind, run_started_at = now(), run_cursor = NULL, run_drift = 0
		    WHERE s.run_kind IS NULL`, tenantID.String(), string(kind))
	if err != nil {
		return false, fmt.Errorf("start dashboard fact run: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RunStep runs one step (batchSize assets) of the tenant's full run; it is
// dashboardfact.ErrOrganizationDeleting while somebody deletes the tenant.
func (r *DashboardFactsRepository) RunStep(ctx context.Context, tenantID shared.ID, batchSize int) (dashboardfact.RunStep, error) {
	var s dashboardfact.RunStep
	if err := requireFactTenant(tenantID); err != nil {
		return s, err
	}
	if batchSize <= 0 {
		batchSize = DefaultDashboardRebuildBatch
	}
	batchSize = min(batchSize, maxDashboardRebuildBatch)
	var kind string
	if err := withStatementTimeout(ctx, r.db.DB, timeoutHeavy, func(tx *sql.Tx) error {
		if ok, err := shareOrganization(ctx, tx, tenantID.String()); err != nil || !ok {
			return errors.Join(err, dashboardfact.ErrOrganizationDeleting)
		}
		return scanNullAsZero(tx.QueryRowContext(ctx, `SELECT done, run_kind, step_drift FROM dash_fact_run_step($1, $2)`,
			tenantID.String(), batchSize), &s.Done, &kind, &s.Drift)
	}); err != nil {
		return s, fmt.Errorf("dashboard fact run step: %w", err)
	}
	s.Kind = dashboardfact.RunKind(kind)
	return s, nil
}

// AgedMarkingDueForPlatform lists the tenants with built facts whose
// age-band marking is older than every (since = the last marking, or the
// last full run when there was none). A marking stamped in the future is due
// too, and starts again one interval ago.
func (r *DashboardFactsRepository) AgedMarkingDueForPlatform(ctx context.Context, every time.Duration, limit int) ([]dashboardfact.AgedMarkingDue, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT tenant_id, LEAST(COALESCE(aged_marked_at, rebuilt_at), now() - make_interval(secs => $1))
		FROM dash_fact_status
		WHERE rebuilt_at IS NOT NULL
		  AND (COALESCE(aged_marked_at, rebuilt_at) < now() - make_interval(secs => $1)
		       OR `+stampedInFutureSQL("COALESCE(aged_marked_at, rebuilt_at)")+`)
		ORDER BY 2, 1
		LIMIT $2`, every.Seconds(), max(limit, 1))
	if err != nil {
		return nil, fmt.Errorf("list dashboard age marking due: %w", err)
	}
	defer rows.Close()
	var out []dashboardfact.AgedMarkingDue
	for rows.Next() {
		var id string
		var d dashboardfact.AgedMarkingDue
		if err := rows.Scan(&id, &d.Since); err != nil {
			return nil, err
		}
		if d.TenantID, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// MaintainPartitionsForPlatform creates the coming F2 partitions and drops
// those past the history window (dash_asset_day_maintain).
func (r *DashboardFactsRepository) MaintainPartitionsForPlatform(ctx context.Context) (created, dropped, moved int, err error) {
	if err = queryRowWithTimeout(ctx, r.db.DB, timeoutHeavy, `SELECT created, dropped, moved FROM dash_asset_day_maintain()`,
		nil, &created, &dropped, &moved); err != nil {
		return 0, 0, 0, fmt.Errorf("maintain dashboard day partitions: %w", err)
	}
	return created, dropped, moved, nil
}

// RequestRebuild records a rebuild request of the tenant unless one was
// recorded less than interval ago; then it returns a *TooSoonError with the
// time the next one is accepted. The check and the write are one statement,
// so two concurrent requests cannot both pass.
func (r *DashboardFactsRepository) RequestRebuild(ctx context.Context, tenantID shared.ID, interval time.Duration) (time.Time, error) {
	if err := requireFactTenant(tenantID); err != nil {
		return time.Time{}, err
	}
	var at time.Time
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO dash_fact_status AS s (tenant_id, rebuild_requested_at) VALUES ($1, now())
		ON CONFLICT (tenant_id) DO UPDATE SET rebuild_requested_at = now()
		    WHERE s.rebuild_requested_at IS NULL OR s.rebuild_requested_at <= now() - make_interval(secs => $2)
		RETURNING rebuild_requested_at`, tenantID.String(), interval.Seconds()).Scan(&at)
	if err == nil {
		return at, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, fmt.Errorf("request dashboard rebuild: %w", err)
	}
	var last time.Time
	if err := scanNullAsZero(r.db.QueryRowContext(ctx,
		`SELECT rebuild_requested_at FROM dash_fact_status WHERE tenant_id = $1`, tenantID.String()), &last); err != nil {
		return time.Time{}, fmt.Errorf("read dashboard rebuild request: %w", err)
	}
	return time.Time{}, &dashboardfact.TooSoonError{RetryAt: last.Add(interval)}
}

// Status returns the tenant's fact status. interval is the rebuild request
// interval (for NextRebuildAt).
func (r *DashboardFactsRepository) Status(ctx context.Context, tenantID shared.ID, interval time.Duration) (dashboardfact.Status, error) {
	var st dashboardfact.Status
	if err := requireFactTenant(tenantID); err != nil {
		return st, err
	}
	var rebuilt, reconciled, requested, started sql.NullTime
	var drift sql.NullInt64
	var running sql.NullString
	err := r.db.QueryRowContext(ctx, `
		SELECT s.rebuilt_at, s.reconciled_at, s.last_drift, s.rebuild_requested_at, s.run_kind, s.run_started_at
		FROM dash_fact_status s WHERE s.tenant_id = $1`, tenantID.String()).
		Scan(&rebuilt, &reconciled, &drift, &requested, &running, &started)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, fmt.Errorf("read dashboard fact status: %w", err)
	}
	if err := r.db.QueryRowContext(ctx,
		`SELECT count(*) FROM dash_dirty_assets WHERE tenant_id = $1`, tenantID.String()).Scan(&st.QueueDepth); err != nil {
		return st, fmt.Errorf("count dashboard changes: %w", err)
	}
	if err := r.db.QueryRowContext(ctx,
		`SELECT count(*) FROM dash_dirty_parked WHERE tenant_id = $1`, tenantID.String()).Scan(&st.ParkedAssets); err != nil {
		return st, fmt.Errorf("count parked dashboard changes: %w", err)
	}
	st.RebuiltAt = factTimePtr(rebuilt)
	st.ReconciledAt = factTimePtr(reconciled)
	st.RebuildRequestedAt = factTimePtr(requested)
	if drift.Valid {
		d := int(drift.Int64)
		st.LastDrift = &d
	}
	st.Running = dashboardfact.RunKind(running.String)
	st.Pending = requested.Valid && (!started.Valid || requested.Time.After(started.Time))
	if requested.Valid {
		if next := requested.Time.Add(interval); next.After(time.Now()) {
			st.NextRebuildAt = &next
		}
	}
	return st, nil
}

func factTimePtr(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}

func scanFactIDs(rows *sql.Rows) ([]shared.ID, error) {
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
