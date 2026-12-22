package postgres

// The inventory reads behind a rule that chooses assets
// (docs/specs/scan-asset-selection.md). Every filter comes from
// filterspec.Compile, so it starts with the tenant and the data scope of the
// person the rule is read as; a filter that does not is refused.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lib/pq"

	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	selection "github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

var _ selectionapp.Store = (*AssetRepository)(nil)

func compiledForAssets(w *filterspec.Where) bool {
	return w != nil && strings.HasPrefix(w.SQL, assetlist.Fields.TenantSQL+" = $")
}

// SelectionCounts counts the assets w matches, reading at most limit+1 of
// them, with their scope status now (archived counts as out of scope), and
// names the first ones by name that are not out of scope.
func (r *AssetRepository) SelectionCounts(ctx context.Context, tenantID shared.ID, w *filterspec.Where, limit, sample int) (selectionapp.Counts, error) {
	var out selectionapp.Counts
	if !compiledForAssets(w) {
		return out, errUncompiledAssetFilter
	}
	tx, err := beginRead(ctx, r.db.DB, assetListTimeout)
	if err != nil {
		return out, fmt.Errorf("begin asset selection: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// The statement's cost estimate always triggers JIT, whose compilation
	// takes seconds where the statement takes a fraction of one.
	if _, err := tx.ExecContext(ctx, `SET LOCAL jit = off`); err != nil {
		return out, fmt.Errorf("asset selection settings: %w", err)
	}
	args := append(append([]any{}, w.Args...), tenantID.String(), limit+1, sample)
	query := buildSelectionCountsSQL(w.SQL, w.NextArg+1, w.NextArg, w.NextArg+2)
	var names []byte
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&out.Matched, &out.OutOfScope, &out.NotCovered, &names); err != nil {
		return selectionapp.Counts{}, assetTimeout(ctx, fmt.Errorf("count asset selection: %w", err))
	}
	if err := json.Unmarshal(names, &out.Sample); err != nil {
		return selectionapp.Counts{}, fmt.Errorf("read asset selection sample: %w", err)
	}
	return out, tx.Commit()
}

// buildSelectionCountsSQL is the statement of SelectionCounts: filter, then the
// placeholders of the row limit, the tenant and the sample size.
//
// Its status per asset is assetlist.ScopeStatusSQL's, with archived first,
// but every scope entry and every host is read once: a name entry meets the
// names it covers by equality on their dot suffixes (a hash join), an address
// or any other entry by assetlist.ScopeNormMatchSQL. The per-asset form reads
// every entry again for each of up to 20,000 assets.
func buildSelectionCountsSQL(filter string, limitArg, tenantArg, sampleArg int) string {
	tenant := fmt.Sprintf("$%d", tenantArg)
	const nameKinds, addrKinds = `('domain', 'subdomain', 'email_domain')`, `('ip_address', 'cidr', 'ip_range')`
	// The assets of inv that an entry of list (ent or exc) covers.
	covered := func(list string) string {
		match := assetlist.ScopeNormMatchSQL("e", "e.kind", "i.host", "i.ip", "i.lname")
		return `SELECT i.id FROM inv i
		  CROSS JOIN LATERAL (SELECT array_to_string(x.p[k:], '.') AS suf
		                      FROM (SELECT string_to_array(i.host, '.') AS p) x, generate_subscripts(x.p, 1) k) s
		  JOIN ` + list + ` e ON e.kind IN ` + nameKinds + ` AND e.root = s.suf AND (e.wild OR s.suf = i.host)
		  UNION
		  SELECT i.id FROM inv i JOIN ` + list + ` e ON e.kind IN ` + addrKinds + ` AND i.ip IS NOT NULL AND ` + match + `
		  UNION
		  SELECT i.id FROM inv i JOIN ` + list + ` e ON e.kind NOT IN ` + nameKinds + ` AND e.kind NOT IN ` + addrKinds + ` AND ` + match
	}
	return `
		WITH m AS MATERIALIZED (
		  SELECT a.id, a.name, a.asset_type, a.status FROM assets a
		  WHERE ` + liveAssetSQL("a") + ` AND ` + filter + fmt.Sprintf(` LIMIT $%d`, limitArg) + `),
		inv AS MATERIALIZED (
		  SELECT h.*, CASE WHEN pg_input_is_valid(h.host, 'inet') THEN h.host::inet END AS ip
		  FROM (SELECT m.*, lower(m.name) AS lname, ` + assetlist.HostSQL("m") + ` AS host FROM m OFFSET 0) h),
		ent AS MATERIALIZED (
		  SELECT st.target_type AS kind, ` + assetlist.ScopeEntryNormSQL("st") + ` FROM scope_targets st
		  WHERE st.tenant_id = ` + tenant + ` AND st.status = 'active' AND (st.expires_at IS NULL OR st.expires_at > now())
		    AND st.ports = '' AND st.protocol = ''),
		exc AS MATERIALIZED (
		  SELECT se.exclusion_type AS kind, ` + assetlist.ScopeEntryNormSQL("se") + ` FROM scope_exclusions se
		  WHERE se.tenant_id = ` + tenant + ` AND se.status = 'active' AND se.approved_at IS NOT NULL
		    AND (se.expires_at IS NULL OR se.expires_at > now())
		    AND se.exclusion_type NOT IN ('finding_type', 'scanner', 'path')),
		covered AS MATERIALIZED (` + covered("ent") + `),
		excluded AS MATERIALIZED (` + covered("exc") + `
		  UNION
		  SELECT srj.asset_id FROM asset_attributions srj JOIN m ON m.id = srj.asset_id
		  WHERE srj.tenant_id = ` + tenant + ` AND srj.state = 'rejected'),
		s AS MATERIALIZED (
		  SELECT i.id, i.name, i.asset_type,
		         i.status = 'archived' OR x.id IS NOT NULL AS out_of_scope,
		         c.id IS NULL AND NOT ` + assetlist.ScopeInternalSQL("i", "i.host", "i.ip") + ` AS not_covered
		  FROM inv i LEFT JOIN excluded x ON x.id = i.id LEFT JOIN covered c ON c.id = i.id)
		SELECT count(*), count(*) FILTER (WHERE out_of_scope), count(*) FILTER (WHERE not_covered AND NOT out_of_scope),
		       COALESCE((SELECT json_agg(json_build_object('id', f.id, 'name', f.name, 'type', f.asset_type) ORDER BY f.name, f.id)
		                 FROM (SELECT id, name, asset_type FROM s WHERE NOT out_of_scope ORDER BY name, id LIMIT ` + fmt.Sprintf("$%d", sampleArg) + `) f), '[]')
		FROM s`
}

// SelectionMembers returns at most limit of the assets w matches, by name, as
// scan dispatch reads a group's members, and how many matches are archived
// (never returned).
func (r *AssetRepository) SelectionMembers(ctx context.Context, w *filterspec.Where, limit int) (selectionapp.Members, error) {
	var out selectionapp.Members
	if !compiledForAssets(w) {
		return out, errUncompiledAssetFilter
	}
	tx, err := beginReadSnapshot(ctx, r.db.DB, assetListTimeout)
	if err != nil {
		return out, fmt.Errorf("begin asset selection: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	from := ` FROM assets a WHERE ` + liveAssetSQL("a") + ` AND ` + w.SQL
	if err := tx.QueryRowContext(ctx, `SELECT count(*)`+from+` AND a.status = 'archived'`, w.Args...).Scan(&out.Archived); err != nil {
		return selectionapp.Members{}, assetTimeout(ctx, fmt.Errorf("count archived selection: %w", err))
	}
	//nolint:gosec // G202: the filter is compiled from registry constants; every value is bound
	rows, err := tx.QueryContext(ctx, `SELECT a.id, a.name, a.asset_type, COALESCE(a.sub_type, ''), a.status, `+scanMemberMatchProps+
		from+` AND a.status <> 'archived' ORDER BY a.name, a.id LIMIT `+fmt.Sprintf("$%d", w.NextArg), append(append([]any{}, w.Args...), limit)...)
	if err != nil {
		return selectionapp.Members{}, assetTimeout(ctx, fmt.Errorf("list asset selection: %w", err))
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		m, err := scanScanMember(rows)
		if err != nil {
			return selectionapp.Members{}, fmt.Errorf("asset selection: %w", err)
		}
		out.Assets = append(out.Assets, m)
	}
	if err := rows.Err(); err != nil {
		return selectionapp.Members{}, assetTimeout(ctx, fmt.Errorf("list asset selection: %w", err))
	}
	return out, tx.Commit()
}

// scanScanMember reads one row of id, name, type, sub-type, status and
// scanMemberMatchProps.
func scanScanMember(rows interface{ Scan(dest ...any) error }) (*assetgroup.ScanMember, error) {
	var (
		id    string
		props []byte
		m     assetgroup.ScanMember
	)
	if err := rows.Scan(&id, &m.Name, &m.Type, &m.SubType, &m.Status, &props); err != nil {
		return nil, fmt.Errorf("scan member: %w", err)
	}
	aid, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("member id: %w", err)
	}
	m.ID = aid
	if len(props) > 0 {
		if err := json.Unmarshal(props, &m.Properties); err != nil {
			return nil, fmt.Errorf("member %s properties: %w", id, err)
		}
	}
	return &m, nil
}

// SelectionReferencesExist reports whether every business unit is the
// tenant's and every owner is a member or a team of it. A record of another
// tenant counts as missing.
func (r *AssetRepository) SelectionReferencesExist(ctx context.Context, tenantID shared.ID, refs selection.References) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, `
		SELECT NOT EXISTS (
		    SELECT 1 FROM unnest($2::uuid[]) AS u(id)
		    WHERE NOT EXISTS (SELECT 1 FROM business_units b WHERE b.id = u.id AND b.tenant_id = $1))
		  AND NOT EXISTS (
		    SELECT 1 FROM unnest($3::uuid[]) AS o(id)
		    WHERE NOT EXISTS (SELECT 1 FROM tenant_members t WHERE t.user_id = o.id AND t.tenant_id = $1)
		      AND NOT EXISTS (SELECT 1 FROM groups g WHERE g.id = o.id AND g.tenant_id = $1))`,
		tenantID.String(), pq.Array(memberIDStrings(refs.BusinessUnits)), pq.Array(memberIDStrings(refs.Owners))).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("check selection references: %w", err)
	}
	return ok, nil
}
