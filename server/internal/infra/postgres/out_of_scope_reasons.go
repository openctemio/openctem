package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// How many rows of a list each reason hides (docs/architecture/out-of-scope.md):
// the list's own WHERE, so its tenant and the caller's data scope, grouped by
// the asset's reason.

// CountOutOfScopeReasons splits the findings a compiled filter selects.
func (r *FindingRepository) CountOutOfScopeReasons(ctx context.Context, w *filterspec.Where) (map[scope.OutOfScopeKind]int64, error) {
	if err := checkFindingWhere(w); err != nil {
		return nil, err
	}
	tx, err := r.beginFindingRead(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	out, err := scanOutOfScopeReasons(ctx, tx, itemReasonsSQL("SELECT findings.asset_id FROM findings WHERE "+w.SQL), w.Args)
	if err != nil {
		return nil, findingTimeout(ctx, err)
	}
	return out, tx.Commit()
}

// CountOutOfScopeReasons splits the live assets a list query selects.
func (r *AssetRepository) CountOutOfScopeReasons(ctx context.Context, q asset.WhereQuery) (map[scope.OutOfScopeKind]int64, error) {
	where, args, _, err := assetListWhere(q)
	if err != nil {
		return nil, err
	}
	tx, err := beginRead(ctx, r.db.DB, assetListTimeout)
	if err != nil {
		return nil, fmt.Errorf("begin asset counts: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	out, err := scanOutOfScopeReasons(ctx, tx,
		"SELECT COALESCE(a.out_of_scope_kind, ''), COUNT(*) FROM assets a WHERE "+where+" AND out_of_scope_hides(a.out_of_scope_kind) GROUP BY 1", args)
	if err != nil {
		return nil, assetTimeout(ctx, err)
	}
	return out, tx.Commit()
}

// itemReasonsSQL counts what hangs off assets per reason. items selects the
// asset_id of each item, with the tenant as $1. They are counted per asset
// first, so each asset is read once.
func itemReasonsSQL(items string) string {
	return "SELECT COALESCE(a.out_of_scope_kind, ''), SUM(i.n) FROM (SELECT asset_id, COUNT(*) AS n FROM (" + items + ") x GROUP BY asset_id) i " +
		"JOIN assets a ON a.id = i.asset_id AND a.tenant_id = $1 WHERE out_of_scope_hides(a.out_of_scope_kind) GROUP BY 1"
}

func scanOutOfScopeReasons(ctx context.Context, tx *sql.Tx, query string, args []any) (map[scope.OutOfScopeKind]int64, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("count out-of-scope reasons: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[scope.OutOfScopeKind]int64{}
	for rows.Next() {
		var kind scope.OutOfScopeKind
		var n int64
		if err := rows.Scan(&kind, &n); err != nil {
			return nil, fmt.Errorf("scan out-of-scope reasons: %w", err)
		}
		out[kind] = n
	}
	return out, rows.Err()
}
