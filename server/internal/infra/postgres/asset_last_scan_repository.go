package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AssetLastScanRepository reads when assets were last scanned
// (assetlist.LastScanSQL). Every query carries the tenant.
type AssetLastScanRepository struct{ db *DB }

// NewAssetLastScanRepository creates the reader.
func NewAssetLastScanRepository(db *DB) *AssetLastScanRepository {
	return &AssetLastScanRepository{db: db}
}

func sharedIDStrings(ids []shared.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

// LastScans returns, for each of the tenant's assets in ids, when it was
// last scanned (nil: never). An asset of another tenant is not in the map.
func (r *AssetLastScanRepository) LastScans(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*time.Time, error) {
	out := make(map[shared.ID]*time.Time, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT a.id::text, `+assetlist.LastScanSQL("a")+`
		FROM assets a WHERE a.tenant_id = $1 AND a.id = ANY($2::uuid[])`, tenantID.String(), pq.Array(sharedIDStrings(ids)))
	if err != nil {
		return nil, fmt.Errorf("read the last scan of assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			raw string
			at  sql.NullTime
		)
		if err := rows.Scan(&raw, &at); err != nil {
			return nil, fmt.Errorf("read the last scan of assets: %w", err)
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("read the last scan of assets: %w", err)
		}
		out[id] = nil
		if at.Valid {
			out[id] = &at.Time
		}
	}
	return out, rows.Err()
}

// NeverScannedInGroups counts, per asset group, the member assets the scope
// covers that were never scanned. ids limits it to those groups, empty is all
// of the tenant's. A group without an asset in the scope is not in the map.
func (r *AssetLastScanRepository) NeverScannedInGroups(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, ids []shared.ID) (map[shared.ID]int, error) {
	return r.neverScanned(ctx, tenantID, scope, ids, "asset_group_members m JOIN asset_groups p ON p.id = m.asset_group_id", "m.asset_group_id")
}

// NeverScannedInUnits is NeverScannedInGroups for business units.
func (r *AssetLastScanRepository) NeverScannedInUnits(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, ids []shared.ID) (map[shared.ID]int, error) {
	return r.neverScanned(ctx, tenantID, scope, ids, "business_unit_assets m JOIN business_units p ON p.id = m.business_unit_id", "m.business_unit_id")
}

// neverScanned counts per parent. members and parent are constants of this
// file. The assets never scanned are counted apart from the visible ones: as a
// plain WHERE the traces are anti joins, four times faster than one look per
// asset on a group of 200,000.
func (r *AssetLastScanRepository) neverScanned(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, ids []shared.ID, members, parent string) (map[shared.ID]int, error) {
	out := map[shared.ID]int{}
	args := []any{tenantID.String()}
	only := ""
	if len(ids) > 0 {
		args = append(args, pq.Array(sharedIDStrings(ids)))
		only = " AND " + parent + " = ANY($2::uuid[])"
	}
	cond, args := dataScopeCond("a.id", scope, args)
	count := `SELECT ` + parent + ` AS parent, COUNT(*) AS n FROM ` + members + `
		JOIN assets a ON a.id = m.asset_id AND a.tenant_id = $1 AND a.deleted_at IS NULL
		WHERE p.tenant_id = $1` + only + ` AND ` + cond
	//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
	q := `SELECT v.parent::text, COALESCE(n.n, 0)
		FROM (` + count + ` GROUP BY 1) v
		LEFT JOIN (` + count + ` AND ` + assetlist.NeverScannedSQL("a") + ` GROUP BY 1) n ON n.parent = v.parent`
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("count assets never scanned: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			raw string
			n   int
		)
		if err := rows.Scan(&raw, &n); err != nil {
			return nil, fmt.Errorf("count assets never scanned: %w", err)
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("count assets never scanned: %w", err)
		}
		out[id] = n
	}
	return out, rows.Err()
}

// AnyScan reports whether any scan or report reached the tenant yet.
func (r *AssetLastScanRepository) AnyScan(ctx context.Context, tenantID shared.ID) (bool, error) {
	var any bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ingest_receipts WHERE tenant_id = $1)
		OR EXISTS (SELECT 1 FROM scan_runs WHERE tenant_id = $1 AND status IN ('completed', 'partial'))
		OR EXISTS (SELECT 1 FROM asset_coverage WHERE tenant_id = $1 AND last_success_at IS NOT NULL)
		OR EXISTS (SELECT 1 FROM asset_attribute_freshness WHERE tenant_id = $1)
		OR EXISTS (SELECT 1 FROM exposure_events WHERE tenant_id = $1)`, tenantID.String()).Scan(&any)
	if err != nil {
		return false, fmt.Errorf("read whether anything was scanned: %w", err)
	}
	return any, nil
}
