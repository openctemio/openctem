package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/assetnoticequeue"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AssetNoticeQueueRepository stores the queue of assets waiting to be
// announced (assetnoticequeue.Store). Every statement is tenant-scoped.
type AssetNoticeQueueRepository struct {
	db *DB
}

var _ assetnoticequeue.Store = (*AssetNoticeQueueRepository)(nil)

// NewAssetNoticeQueueRepository creates the repository.
func NewAssetNoticeQueueRepository(db *DB) *AssetNoticeQueueRepository {
	return &AssetNoticeQueueRepository{db: db}
}

// Queue adds assets to the tenant's queue.
func (r *AssetNoticeQueueRepository) Queue(ctx context.Context, tenantID shared.ID, items []assetnoticequeue.Item) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, len(items))
	exposed := make([]bool, len(items))
	runs := make([]string, len(items))
	edges := make([]string, len(items))
	queued := make([]time.Time, len(items))
	for i, it := range items {
		ids[i], exposed[i], edges[i], queued[i] = it.AssetID.String(), it.BecameExposed, it.EdgeProvider, it.QueuedAt
		if !it.RunID.IsZero() {
			runs[i] = it.RunID.String()
		}
	}
	// The window row first: it is what DueTenants reads. It is never removed,
	// so nothing queued can be left without one.
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO new_asset_windows (tenant_id, closes_at) VALUES ($1, 'epoch')
		ON CONFLICT (tenant_id) DO NOTHING`, tenantID.String()); err != nil {
		return fmt.Errorf("open asset notice window: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO new_asset_pending (tenant_id, asset_id, became_exposed, run_id, edge_provider, queued_at)
		SELECT DISTINCT ON (u.asset_id) $1::uuid, u.asset_id::uuid, u.exposed, NULLIF(u.run_id, '')::uuid, u.edge, u.queued_at
		FROM unnest($2::text[], $3::boolean[], $4::text[], $5::text[], $6::timestamptz[])
		     AS u(asset_id, exposed, run_id, edge, queued_at)
		ON CONFLICT (tenant_id, asset_id) DO NOTHING`,
		tenantID.String(), pq.Array(ids), pq.Array(exposed), pq.Array(runs), pq.Array(edges), pq.Array(queued)); err != nil {
		return fmt.Errorf("queue asset notice: %w", err)
	}
	return nil
}

// DueTenants lists the tenants with a settled asset and no open window.
func (r *AssetNoticeQueueRepository) DueTenants(ctx context.Context, now, settled time.Time) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT w.tenant_id FROM new_asset_windows w
		WHERE w.closes_at <= $1
		  AND EXISTS (SELECT 1 FROM new_asset_pending p WHERE p.tenant_id = w.tenant_id AND p.queued_at <= $2)
		LIMIT 500`, now, settled)
	if err != nil {
		return nil, fmt.Errorf("due asset notices: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("due asset notices: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Take claims a due tenant and sends what it queued, in one transaction: the
// window row lock keeps every other copy out, and a failed send removes
// nothing.
func (r *AssetNoticeQueueRepository) Take(ctx context.Context, tenantID shared.ID, now, settled, closes time.Time,
	send func(context.Context, []assetnoticequeue.Item) error,
) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin asset notice: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var claimed string
	err = tx.QueryRowContext(ctx, `
		SELECT tenant_id FROM new_asset_windows
		WHERE tenant_id = $1 AND closes_at <= $2
		FOR UPDATE SKIP LOCKED`, tenantID.String(), now).Scan(&claimed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // another copy has it, or sent it just now
	}
	if err != nil {
		return fmt.Errorf("claim asset notice: %w", err)
	}

	items, err := takePendingAssets(ctx, tx, tenantID, settled)
	if err != nil {
		return err
	}
	if len(items) > 0 {
		if err := send(ctx, items); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE new_asset_windows SET closes_at = $2 WHERE tenant_id = $1`,
			tenantID.String(), closes); err != nil {
			return fmt.Errorf("close asset notice window: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit asset notice: %w", err)
	}
	return nil
}

// takePendingAssets removes the settled rows and reads their assets. A deleted
// or rejected asset is dropped without being named.
func takePendingAssets(ctx context.Context, tx *sql.Tx, tenantID shared.ID, settled time.Time) ([]assetnoticequeue.Item, error) {
	rows, err := tx.QueryContext(ctx, `
		WITH taken AS (
			DELETE FROM new_asset_pending WHERE tenant_id = $1 AND queued_at <= $2
			RETURNING asset_id, became_exposed, run_id, edge_provider, queued_at
		)
		SELECT t.asset_id, t.became_exposed, t.run_id, t.edge_provider, t.queued_at,
		       a.name, a.asset_type, a.exposure, a.first_seen,
		       EXISTS (SELECT 1 FROM asset_attributions aa
		               WHERE aa.tenant_id = a.tenant_id AND aa.asset_id = a.id AND aa.state = ANY($3)),
		       a.program_only AND EXISTS (SELECT 1 FROM asset_program_links pl
		               JOIN bounty_programs pp ON pp.tenant_id = pl.tenant_id AND pp.id = pl.program_id
		               WHERE pl.tenant_id = a.tenant_id AND pl.asset_id = a.id AND pp.visibility = 'private')
		FROM taken t
		JOIN assets a ON a.id = t.asset_id AND a.tenant_id = $1 AND a.deleted_at IS NULL
		WHERE NOT EXISTS (SELECT 1 FROM asset_attributions aa
		                  WHERE aa.tenant_id = a.tenant_id AND aa.asset_id = a.id AND aa.state = $4)
		ORDER BY t.queued_at, a.name`,
		tenantID.String(), settled,
		pq.Array([]string{string(attribution.StateDiscovered), string(attribution.StateNeedsReview), string(attribution.StateCandidate)}),
		string(attribution.StateRejected))
	if err != nil {
		return nil, fmt.Errorf("take queued assets: %w", err)
	}
	defer rows.Close()
	var out []assetnoticequeue.Item
	for rows.Next() {
		var (
			it       assetnoticequeue.Item
			run      sql.NullString
			exposure sql.NullString
			seen     sql.NullTime
		)
		if err := rows.Scan(&it.AssetID, &it.BecameExposed, &run, &it.EdgeProvider, &it.QueuedAt,
			&it.Name, &it.Type, &exposure, &seen, &it.ToReview, &it.Restricted); err != nil {
			return nil, fmt.Errorf("scan queued asset: %w", err)
		}
		it.Exposure, it.FirstSeen = exposure.String, seen.Time
		if run.Valid {
			if id, err := shared.IDFromString(run.String); err == nil {
				it.RunID = id
			}
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Owners returns the active people and teams of the tenant who are
// responsible for any of assetIDs.
func (r *AssetNoticeQueueRepository) Owners(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) ([]assetnoticequeue.Owner, error) {
	ids := make([]string, len(assetIDs))
	for i, id := range assetIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT CASE WHEN ao.user_id IS NOT NULL THEN 'user' ELSE 'group' END,
		       COALESCE(ao.user_id, ao.group_id)::text, array_agg(DISTINCT ao.asset_id::text)
		FROM asset_owners ao
		JOIN assets a ON a.id = ao.asset_id AND a.tenant_id = $1
		WHERE ao.asset_id = ANY($2::uuid[]) AND ao.ownership_type IN `+responsibleOwnerTypesSQL+`
		  AND (
			(ao.user_id IS NOT NULL AND EXISTS (SELECT 1 FROM tenant_members tm
				WHERE tm.tenant_id = $1 AND tm.user_id = ao.user_id AND tm.status = 'active'
				  AND (tm.expires_at IS NULL OR tm.expires_at > now())))
			OR (ao.user_id IS NULL AND EXISTS (SELECT 1 FROM groups g
				WHERE g.id = ao.group_id AND g.tenant_id = $1 AND g.is_active)))
		GROUP BY 1, 2
		ORDER BY 1, 2`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("asset owners: %w", err)
	}
	defer rows.Close()
	var out []assetnoticequeue.Owner
	for rows.Next() {
		var (
			o     assetnoticequeue.Owner
			owned pq.StringArray
		)
		if err := rows.Scan(&o.Audience, &o.ID, &owned); err != nil {
			return nil, fmt.Errorf("asset owners: %w", err)
		}
		for _, s := range owned {
			id, err := shared.IDFromString(s)
			if err != nil {
				return nil, fmt.Errorf("asset owners: %w", err)
			}
			o.AssetIDs = append(o.AssetIDs, id)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
