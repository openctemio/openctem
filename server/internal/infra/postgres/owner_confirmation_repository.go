package postgres

// Owner confirmation (docs/architecture/owner-confirmation.md): the daily
// job's store. Every statement is pinned to one tenant. The eligibility test
// is assetlist.OwnerConfirmationEligibleSQL, the one place that decides which
// assets owners are asked about.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/ownerconfirm"
)

// ownerConfirmationTimeout bounds one tenant run.
const ownerConfirmationTimeout = 60 * time.Second

// OwnerConfirmationRepository maintains asset_owner_confirmations and
// asset_owner_confirmation_runs.
type OwnerConfirmationRepository struct {
	db *DB
}

// NewOwnerConfirmationRepository creates the repository.
func NewOwnerConfirmationRepository(db *DB) *OwnerConfirmationRepository {
	return &OwnerConfirmationRepository{db: db}
}

// ownerConfirmationEnabledSQL is true for a tenant row t whose policy has
// not switched the question off (the zero value is on).
const ownerConfirmationEnabledSQL = `COALESCE(t.settings->'owner_confirmation'->>'disabled', 'false') <> 'true'`

// ownerConfirmationIntervalSQL is the tenant's interval in days, clamped to
// the allowed 30..730 and 180 when unset.
const ownerConfirmationIntervalSQL = `LEAST(730, GREATEST(30, COALESCE(
	CASE WHEN t.settings->'owner_confirmation'->>'interval_days' ~ '^[0-9]{1,5}$'
		THEN NULLIF((t.settings->'owner_confirmation'->>'interval_days')::int, 0) END, 180)))`

// DueTenants returns up to limit tenants with the question on that have not
// run within the last day, the longest waiting first. Tenants without assets
// are left out.
func (r *OwnerConfirmationRepository) DueTenants(ctx context.Context, limit int) ([]ownerconfirm.TenantPolicy, error) {
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT t.id::text, %s FROM tenants t
		LEFT JOIN asset_owner_confirmation_runs r ON r.tenant_id = t.id
		WHERE %s
			AND (r.last_run_at IS NULL OR r.last_run_at < now() - make_interval(hours => %d) OR %s)
			AND EXISTS (SELECT 1 FROM assets a WHERE a.tenant_id = t.id)
		ORDER BY r.last_run_at NULLS FIRST, t.id
		LIMIT $1`, ownerConfirmationIntervalSQL, ownerConfirmationEnabledSQL, ownerconfirm.RunEveryHours,
		stampedInFutureSQL("r.last_run_at")), limit)
	if err != nil {
		return nil, fmt.Errorf("due owner confirmation tenants: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ownerconfirm.TenantPolicy
	for rows.Next() {
		var p ownerconfirm.TenantPolicy
		if err := rows.Scan(&p.ID, &p.IntervalDays); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ownerConfirmationClaimSQL records the run of tenant $1 when it is on and
// has not run within the last day. No row back means: skip it.
var ownerConfirmationClaimSQL = fmt.Sprintf(`
INSERT INTO asset_owner_confirmation_runs AS r (tenant_id, last_run_at)
SELECT t.id, now() FROM tenants t WHERE t.id = $1 AND %s
ON CONFLICT (tenant_id) DO UPDATE SET last_run_at = now()
	WHERE r.last_run_at < now() - make_interval(hours => %d) OR %s
RETURNING 1`, ownerConfirmationEnabledSQL, ownerconfirm.RunEveryHours, stampedInFutureSQL("r.last_run_at"))

// A due question about an asset that is no longer eligible has nothing to
// ask: it goes. Confirmed and disputed rows stay as history.
//
//nolint:gosec // G202: fixed SQL fragments from the asset list registry, numbered placeholders only
var ownerConfirmationPruneSQL = `
DELETE FROM asset_owner_confirmations c USING assets a
WHERE c.tenant_id = $1 AND c.state = 'due' AND a.tenant_id = $1 AND a.id = c.asset_id
	AND NOT ` + assetlist.OwnerConfirmationEligibleSQL("a")

// The eligible assets without a row, or confirmed longer ago than the
// interval, become due. At most $3 per run; a disputed or due row is never
// touched.
var ownerConfirmationAskSQL = `
WITH cand AS (
	SELECT a.id FROM assets a
	LEFT JOIN asset_owner_confirmations c ON c.tenant_id = a.tenant_id AND c.asset_id = a.id
	WHERE a.tenant_id = $1 AND ` + assetlist.OwnerConfirmationEligibleSQL("a") + `
		AND (c.asset_id IS NULL OR (c.state = 'confirmed'
			AND COALESCE(c.confirmed_at, c.answered_at, '-infinity') < now() - make_interval(days => $2)))
	ORDER BY a.id
	LIMIT $3
)
INSERT INTO asset_owner_confirmations AS f (tenant_id, asset_id, state, requested_at, updated_at)
SELECT $1, cand.id, 'due', now(), now() FROM cand
ON CONFLICT (tenant_id, asset_id) DO UPDATE
	SET state = 'due', requested_at = now(), reminded_at = NULL, updated_at = now()
	WHERE f.state = 'confirmed'
RETURNING asset_id::text`

// A question still waiting after the reminder time is repeated once.
var ownerConfirmationRemindSQL = fmt.Sprintf(`
UPDATE asset_owner_confirmations SET reminded_at = now(), updated_at = now()
WHERE tenant_id = $1 AND asset_id IN (
	SELECT asset_id FROM asset_owner_confirmations
	WHERE tenant_id = $1 AND state = 'due' AND reminded_at IS NULL
		AND requested_at < now() - make_interval(days => %d)
	ORDER BY asset_id LIMIT $2)
RETURNING asset_id::text`, ownerconfirm.ReminderAfterDays)

// Run does one tenant's daily pass in one transaction: claim the day, drop
// the due questions that no longer apply, ask about up to limit more assets
// and mark the reminders. It never touches an asset or its owners.
func (r *OwnerConfirmationRepository) Run(ctx context.Context, tenantID string, intervalDays, limit int) (res ownerconfirm.Run, err error) {
	defer func() { err = queueBatchTimeout(ctx, err) }()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", ownerConfirmationTimeout.Milliseconds())); err != nil {
		return res, err
	}
	var one int
	if err := tx.QueryRowContext(ctx, ownerConfirmationClaimSQL, tenantID).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			res.Skipped = true
			return res, nil
		}
		return res, fmt.Errorf("owner confirmation claim: %w", err)
	}
	pruned, err := tx.ExecContext(ctx, ownerConfirmationPruneSQL, tenantID)
	if err != nil {
		return res, fmt.Errorf("owner confirmation prune: %w", err)
	}
	if n, e := pruned.RowsAffected(); e == nil {
		res.Removed = int(n)
	}
	if res.Asked, err = scanOwnerConfirmationIDs(tx.QueryContext(ctx, ownerConfirmationAskSQL, tenantID, intervalDays, limit)); err != nil {
		return res, fmt.Errorf("owner confirmation ask: %w", err)
	}
	if res.Reminded, err = scanOwnerConfirmationIDs(tx.QueryContext(ctx, ownerConfirmationRemindSQL, tenantID, limit)); err != nil {
		return res, fmt.Errorf("owner confirmation remind: %w", err)
	}
	return res, tx.Commit()
}

func scanOwnerConfirmationIDs(rows *sql.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// OwnerAssets returns, for each active member of the tenant who owns any of
// the assets, their asset names (at most ownerconfirm.MaxNoticeNames) and how
// many assets in all. Group owners are not listed.
func (r *OwnerConfirmationRepository) OwnerAssets(ctx context.Context, tenantID string, assetIDs []string) ([]ownerconfirm.OwnerAssets, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT ao.user_id::text, a.name
		FROM asset_owners ao
		JOIN assets a ON a.id = ao.asset_id AND a.tenant_id = $1
		WHERE ao.asset_id = ANY($2::uuid[]) AND ao.user_id IS NOT NULL
			AND ao.user_id IN (SELECT user_id FROM tenant_members WHERE tenant_id = $1 AND status = 'active')
		ORDER BY ao.user_id, a.name`, tenantID, pq.Array(assetIDs))
	if err != nil {
		return nil, fmt.Errorf("owner confirmation owners: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ownerconfirm.OwnerAssets
	for rows.Next() {
		var uid, name string
		if err := rows.Scan(&uid, &name); err != nil {
			return nil, err
		}
		if n := len(out); n == 0 || out[n-1].UserID != uid {
			out = append(out, ownerconfirm.OwnerAssets{UserID: uid})
		}
		o := &out[len(out)-1]
		o.Total++
		if len(o.Names) < ownerconfirm.MaxNoticeNames {
			o.Names = append(o.Names, name)
		}
	}
	return out, rows.Err()
}
