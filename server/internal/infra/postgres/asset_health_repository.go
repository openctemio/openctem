package postgres

// Inventory health facts (docs/architecture/inventory-health.md): the
// reconciler's store. RefreshBatch recomputes one key range of a tenant's
// assets with the registry's health rules (assetlist.MissingFieldsSQL,
// MissingLinksSQL) and rewrites asset_health_facts for exactly that range;
// asset_health_runs keeps the cursor, so a large tenant is refreshed over
// several ticks. Every statement is pinned to one tenant.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
)

// assetHealthTimeout bounds one batch statement.
const assetHealthTimeout = 30 * time.Second

// AssetHealthRepository maintains asset_health_facts and asset_health_runs.
type AssetHealthRepository struct {
	db *DB
}

// NewAssetHealthRepository creates the repository.
func NewAssetHealthRepository(db *DB) *AssetHealthRepository {
	return &AssetHealthRepository{db: db}
}

// assetHealthBatchSQL recomputes the assets of tenant $1 after cursor $2 (or
// from the start when NULL), at most $3 of them, in id order. A tracked
// asset with a gap gets its row (rewritten only when the gap changed); any
// other asset of the range loses its row. Returns the last id of the range
// and how many assets it held. The range is materialized first, so the gap
// subqueries run per asset of the batch (index probes) rather than as one
// hashed scan of the tenant per batch.
var assetHealthBatchSQL = `
WITH ids AS MATERIALIZED (
	SELECT a.id FROM assets a
	WHERE a.tenant_id = $1 AND ($2::uuid IS NULL OR a.id > $2::uuid)
	ORDER BY a.id
	LIMIT $3
), cand AS MATERIALIZED (
	SELECT a.id,
		CASE WHEN ` + assetlist.HealthTracked("a") + ` THEN ` + assetlist.MissingFieldsSQL("a") + ` ELSE ARRAY[]::text[] END AS mf,
		CASE WHEN ` + assetlist.HealthTracked("a") + ` THEN ` + assetlist.MissingLinksSQL("a") + ` ELSE ARRAY[]::text[] END AS ml
	FROM ids JOIN assets a ON a.tenant_id = $1 AND a.id = ids.id
), up AS (
	INSERT INTO asset_health_facts AS f (tenant_id, asset_id, missing_fields, missing_links, computed_at)
	SELECT $1, c.id, c.mf, c.ml, now() FROM cand c
	WHERE cardinality(c.mf) > 0 OR cardinality(c.ml) > 0
	ON CONFLICT (tenant_id, asset_id) DO UPDATE
		SET missing_fields = EXCLUDED.missing_fields, missing_links = EXCLUDED.missing_links, computed_at = EXCLUDED.computed_at
		WHERE f.missing_fields IS DISTINCT FROM EXCLUDED.missing_fields OR f.missing_links IS DISTINCT FROM EXCLUDED.missing_links
	RETURNING 1
), del AS (
	DELETE FROM asset_health_facts f USING cand c
	WHERE f.tenant_id = $1 AND f.asset_id = c.id AND cardinality(c.mf) = 0 AND cardinality(c.ml) = 0
	RETURNING 1
)
SELECT (SELECT c.id::text FROM cand c ORDER BY c.id DESC LIMIT 1), (SELECT count(*) FROM cand),
	(SELECT count(*) FROM up), (SELECT count(*) FROM del)`

// AssetHealthBatch is what one batch did.
type AssetHealthBatch struct {
	// Seen is the assets of the range; fewer than the limit means the
	// tenant's refresh is complete.
	Seen int
	// Written and Removed count fact rows inserted or changed, and removed.
	Written, Removed int
}

// DueTenants returns up to limit tenants whose facts are older than maxAge
// (or never computed, or a refresh in progress), refreshes in progress
// first, then the oldest. Facts stamped in the future are due. Tenants without
// assets are left out.
func (r *AssetHealthRepository) DueTenants(ctx context.Context, maxAge time.Duration, limit int) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT t.id::text FROM tenants t
		LEFT JOIN asset_health_runs hr ON hr.tenant_id = t.id
		WHERE (hr.tenant_id IS NULL OR hr.cursor_id IS NOT NULL OR hr.refreshed_at IS NULL
				OR hr.refreshed_at < now() - make_interval(secs => $1)
				OR `+stampedInFutureSQL("hr.refreshed_at")+`)
			AND EXISTS (SELECT 1 FROM assets a WHERE a.tenant_id = t.id)
		ORDER BY (hr.cursor_id IS NULL), hr.refreshed_at NULLS FIRST, t.id
		LIMIT $2`, maxAge.Seconds(), limit)
	if err != nil {
		return nil, fmt.Errorf("due health tenants: %w", err)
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

// RefreshBatch recomputes the next range (RefreshBatchDetail) and returns how
// many assets it held.
func (r *AssetHealthRepository) RefreshBatch(ctx context.Context, tenantID string, limit int) (int, error) {
	res, err := r.RefreshBatchDetail(ctx, tenantID, limit)
	return res.Seen, err
}

// RefreshBatchDetail recomputes the next range of the tenant's assets and moves the
// cursor. When the range is the last one the run is marked refreshed and the
// cursor cleared. The batch and the cursor move commit together.
func (r *AssetHealthRepository) RefreshBatchDetail(ctx context.Context, tenantID string, limit int) (res AssetHealthBatch, err error) {
	defer func() { err = queueBatchTimeout(ctx, err) }()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", assetHealthTimeout.Milliseconds())); err != nil {
		return res, err
	}
	var cursor sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT cursor_id::text FROM asset_health_runs WHERE tenant_id = $1 FOR UPDATE`, tenantID).Scan(&cursor)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return res, fmt.Errorf("health cursor: %w", err)
	}
	var cur any
	if cursor.Valid {
		cur = cursor.String
	}
	var last sql.NullString
	if err := tx.QueryRowContext(ctx, assetHealthBatchSQL, tenantID, cur, limit).Scan(&last, &res.Seen, &res.Written, &res.Removed); err != nil {
		return res, fmt.Errorf("health batch: %w", err)
	}
	if res.Seen < limit {
		// The last range: the whole tenant has been looked at.
		_, err = tx.ExecContext(ctx, `
			INSERT INTO asset_health_runs (tenant_id, refreshed_at, cursor_id, assets_seen, duration_ms)
			VALUES ($1, now(), NULL, $2, 0)
			ON CONFLICT (tenant_id) DO UPDATE SET refreshed_at = now(), cursor_id = NULL,
				assets_seen = CASE WHEN asset_health_runs.cursor_id IS NULL THEN 0 ELSE asset_health_runs.assets_seen END + $2,
				duration_ms = (EXTRACT(EPOCH FROM (now() - COALESCE(asset_health_runs.started_at, now()))) * 1000)::int,
				started_at = NULL`, tenantID, res.Seen)
	} else {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO asset_health_runs (tenant_id, cursor_id, assets_seen, started_at)
			VALUES ($1, $2, $3, now())
			ON CONFLICT (tenant_id) DO UPDATE SET cursor_id = $2,
				assets_seen = CASE WHEN asset_health_runs.cursor_id IS NULL THEN 0 ELSE asset_health_runs.assets_seen END + $3,
				started_at = COALESCE(asset_health_runs.started_at, now())`, tenantID, last.String, res.Seen)
	}
	if err != nil {
		return res, fmt.Errorf("health run: %w", err)
	}
	return res, tx.Commit()
}

// FactsOf returns the stored gaps of one asset of the tenant (nil, nil when it
// has none). Used by tests and the asset page.
func (r *AssetHealthRepository) FactsOf(ctx context.Context, tenantID, assetID string) (fields, links []string, err error) {
	var f, l pq.StringArray
	err = r.db.QueryRowContext(ctx, `SELECT missing_fields, missing_links FROM asset_health_facts WHERE tenant_id = $1 AND asset_id = $2`,
		tenantID, assetID).Scan(&f, &l)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	return f, l, err
}
