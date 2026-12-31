package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// assetListTimeout bounds one list or count statement: a filter that
// cannot finish in time is a 503 QUERY_TIMEOUT.
const assetListTimeout = interactiveReadTimeout

var errUncompiledAssetFilter = errors.New("asset filter was not compiled for the assets registry")

// maxAssetPageRows is the largest asset list page. The list params clamp
// per_page to it already; the repository clamps again so no caller can size
// a page (or its allocation) from input.
const maxAssetPageRows = 100

// findingCountSortSQL is the alias of the list's open-findings join; a sort
// on it needs that join for every candidate row.
const findingCountSortSQL = "fc."

// buildAssetPageQuery is one list page: the page's ids first, from assets
// alone (where, order, limit, offset), then the full rows of those ids
// (selectList, with its per-asset joins) in the same order. The per-asset
// joins then run for the page's rows only, whatever the planner makes of
// the filter: a filter that is a join (a range, a domain) under a data scope
// otherwise had the open-findings count computed for every row in scope
// before the page was cut. A sort on the open-findings count needs that
// count for every row, so it keeps the one-statement form.
func buildAssetPageQuery(selectList, where, order string, limit, offset int) string {
	page := fmt.Sprintf(" LIMIT %d OFFSET %d", limit, offset)
	//nolint:gosec // G202: where and order are compiled from registry constants; every value is bound
	if strings.Contains(order, findingCountSortSQL) {
		return selectList + " WHERE " + where + " ORDER BY " + order + page
	}
	//nolint:gosec // G202: as above
	return selectList + " WHERE a.id IN (SELECT a.id FROM assets a WHERE " + where + " ORDER BY " + order + page + ") ORDER BY " + order
}

// assetTimeout maps a statement timeout to asset.ErrQueryTimeout. The
// sentinel replaces the driver text: the timeout is all the caller learns.
func assetTimeout(ctx context.Context, err error) error {
	return readTimeout(ctx, readAssets, asset.ErrQueryTimeout, err)
}

// assetKeysetOrder is the keyset order of WhereQuery.Keyset; the index
// idx_assets_tenant_last_seen serves it per tenant.
const assetKeysetOrder = "a.last_seen DESC, a.id DESC"

// assetIDKeysetOrder is the order of WhereQuery.KeysetByID, served by
// uq_assets_tenant_id_id.
const assetIDKeysetOrder = "a.id DESC"

// assetListWhere is the WHERE of a list query on the alias "a", its values
// and the first free placeholder: the compiled filter, live assets only, and
// the properties param.
func assetListWhere(q asset.WhereQuery) (where string, args []any, next int, err error) {
	// Defense in depth: a WHERE that does not start with the tenant
	// predicate did not come from filterspec.Compile.
	if q.Where == nil || !strings.HasPrefix(q.Where.SQL, assetlist.Fields.TenantSQL+" = $") || q.Where.OrderBy == "" {
		return "", nil, 0, errUncompiledAssetFilter
	}
	where = liveAssetSQL("a") + " AND " + q.Where.SQL
	args = append([]any{}, q.Where.Args...)
	next = q.Where.NextArg
	if cond, propArgs := propertiesCondition(q.Properties, next); cond != "" {
		where += " AND " + cond
		args = append(args, propArgs...)
		next += len(propArgs)
	}
	return where, args, next, nil
}

// textOrderSQL asks the database how it sorts text; it reads no table.
const textOrderSQL = `SELECT CASE WHEN 'a' < 'B' THEN $1::text ELSE $2::text END`

// ListWhere lists one page of the assets a compiled filter matches (the
// list query contract). The filter starts with the caller's tenant and data
// scope; soft-deleted assets never match. The total is exact up to
// asset.CountCap and capped above it, so a count never reads the whole
// tenant.
func (r *AssetRepository) ListWhere(ctx context.Context, q asset.WhereQuery) (asset.WhereResult, error) {
	where, args, next, err := assetListWhere(q)
	if err != nil {
		return asset.WhereResult{}, err
	}
	tx, err := beginRead(ctx, r.db.DB, assetListTimeout)
	if err != nil {
		return asset.WhereResult{}, fmt.Errorf("begin asset list: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	perPage := q.PerPage
	if perPage <= 0 {
		perPage = 20
	}
	if perPage > maxAssetPageRows {
		perPage = maxAssetPageRows
	}
	page := max(q.Page, 1)

	countSQL := cappedCountSQL(where)
	var total int64
	if err := tx.QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return asset.WhereResult{}, assetTimeout(ctx, fmt.Errorf("count assets: %w", err))
	}
	capped := total > asset.CountCap
	if capped {
		total = asset.CountCap
	}

	listWhere, listArgs, order, offset := where, args, q.Where.OrderBy, (page-1)*perPage
	switch {
	case q.Keyset && q.KeysetByID:
		order, offset = assetIDKeysetOrder, 0
		if q.After != nil {
			listWhere += fmt.Sprintf(" AND a.id < $%d::uuid", next)
			listArgs = append(listArgs, q.After.ID.String())
		}
	case q.Keyset:
		order, offset = assetKeysetOrder, 0
		if q.After != nil {
			listWhere += fmt.Sprintf(" AND (a.last_seen, a.id) < ($%d::timestamptz, $%d::uuid)", next, next+1)
			listArgs = append(listArgs, q.After.LastSeen, q.After.ID.String())
		}
	}
	var textOrder string
	if q.Keyset && q.KeysetByID && q.After == nil {
		if err := tx.QueryRowContext(ctx, textOrderSQL, asset.TextOrderLanguage, asset.TextOrderBytes).Scan(&textOrder); err != nil {
			return asset.WhereResult{}, assetTimeout(ctx, fmt.Errorf("read the text order: %w", err))
		}
	}
	query := buildAssetPageQuery(r.selectQuery(ctx), listWhere, order, perPage, offset)
	rows, err := tx.QueryContext(ctx, query, listArgs...)
	if err != nil {
		return asset.WhereResult{}, assetTimeout(ctx, fmt.Errorf("list assets: %w", err))
	}
	defer func() { _ = rows.Close() }()
	// A constant capacity: perPage is clamped to maxAssetPageRows above.
	data := make([]*asset.Asset, 0, maxAssetPageRows)
	for rows.Next() {
		a, err := r.scanAssetFromRows(rows)
		if err != nil {
			return asset.WhereResult{}, err
		}
		data = append(data, a)
	}
	if err := rows.Err(); err != nil {
		return asset.WhereResult{}, assetTimeout(ctx, fmt.Errorf("list assets: %w", err))
	}
	if err := tx.Commit(); err != nil {
		return asset.WhereResult{}, fmt.Errorf("commit asset list: %w", err)
	}
	res := asset.WhereResult{Data: data, Total: total, Capped: capped, Page: page, PerPage: perPage, TextOrder: textOrder}
	res.TotalPages = int((total + int64(perPage) - 1) / int64(perPage))
	if q.Keyset && len(data) == perPage {
		last := data[len(data)-1]
		cur := asset.Cursor{ID: last.ID()}
		if !q.KeysetByID {
			cur.LastSeen = last.LastSeen()
		}
		res.NextCursor = cur.Encode()
	}
	return res, nil
}

// CountCapped counts, for each compiled filter, the live assets it matches
// as the list's total does (an exact total up to asset.CountCap, capped
// above it), in one read-only transaction on one connection. Each filter is
// its own statement with the list's statement timeout, so a count here is
// never slower or likelier to time out than the same filter's list. Every
// filter comes from filterspec.Compile (tenant and data scope first, bound
// values); the Needs attention summary counts its reasons with it.
func (r *AssetRepository) CountCapped(ctx context.Context, ws []*filterspec.Where) ([]asset.CappedCount, error) {
	for _, w := range ws {
		if w == nil || !strings.HasPrefix(w.SQL, assetlist.Fields.TenantSQL+" = $") {
			return nil, errUncompiledAssetFilter
		}
	}
	tx, err := beginRead(ctx, r.db.DB, assetListTimeout)
	if err != nil {
		return nil, fmt.Errorf("begin asset counts: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	out := make([]asset.CappedCount, len(ws))
	for i, w := range ws {
		var total int64
		if err := tx.QueryRowContext(ctx, cappedCountSQL(liveAssetSQL("a")+" AND "+w.SQL), w.Args...).Scan(&total); err != nil {
			return nil, assetTimeout(ctx, fmt.Errorf("count assets: %w", err))
		}
		out[i] = asset.CappedCount{Total: min(total, asset.CountCap), Capped: total > asset.CountCap}
	}
	return out, tx.Commit()
}

// cappedCountSQL counts the assets a WHERE selects, reading at most
// asset.CountCap+1 of them (the list's total).
func cappedCountSQL(where string) string {
	//nolint:gosec // G202: where is compiled from registry constants; every value is bound
	return fmt.Sprintf("SELECT count(*) FROM (SELECT 1 FROM assets a WHERE %s LIMIT %d) c", where, asset.CountCap+1)
}
