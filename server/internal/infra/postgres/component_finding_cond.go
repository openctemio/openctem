package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// packageVulnCond is the condition of an open package vulnerability for the
// caller on ctx: a finding of type vulnerability in an open status, not held
// for checking, not only on a side branch, and visible to the caller
// (findingViewerCond). Asset scope, tenant and the asset_out_of_scope flag are
// the statement's own.
func packageVulnCond(ctx context.Context, alias, tenantExpr string, scope *shared.DataScope) string {
	return "(" + alias + ".finding_type = '" + string(vulnerability.FindingTypeVulnerability) + "' AND " +
		vulnerability.OpenStatusSQL(alias+".status") + " AND NOT " + alias + ".branch_only AND " +
		vulnerability.NotHeldSQL(alias+".verification_state") + " AND " +
		findingViewerCond(ctx, alias, tenantExpr, scope) + ")"
}

// packageVulnKeySQL names the vulnerability of finding f (catalog row v, left
// joined): its CVE id, else the scanner's advisory id, else the finding
// itself, so one vulnerability on ten assets is one.
const packageVulnKeySQL = `COALESCE(NULLIF(upper(v.cve_id), ''), NULLIF(upper(f.cve_id), ''), NULLIF(upper(f.rule_id), ''), f.id::text)`

// openFixesByVersion returns, per version of the package, one entry for each
// open vulnerability with the fixed versions its findings and the catalog
// name.
func (r *ComponentRepository) openFixesByVersion(ctx context.Context, tenantID, productID shared.ID,
	scope *shared.DataScope) (map[string][]vulnerability.PackageFixSibling, error) {
	args := &sqlArgs{}
	tenant := args.add(tenantID.String())
	product := args.add(productID.String())
	scoped := args.scope("s.asset_id", scope)
	rows, err := r.db.QueryContext(ctx, `
		WITH links AS (
			SELECT DISTINCT s.asset_id, s.software_version_id AS version_id
			FROM asset_software s
			JOIN assets a ON a.id = s.asset_id AND a.tenant_id = s.tenant_id AND a.deleted_at IS NULL
			WHERE s.tenant_id = `+tenant+` AND s.product_id = `+product+` AND s.source = 'package'
			  AND s.superseded_at IS NULL`+scoped+`
		)
		SELECT l.version_id::text, `+packageVulnKeySQL+` AS vuln,
		       jsonb_agg(DISTINCT f.metadata->'fixed_versions') FILTER (WHERE jsonb_typeof(f.metadata->'fixed_versions') = 'array'),
		       jsonb_agg(DISTINCT to_jsonb(v.fixed_versions)) FILTER (WHERE v.fixed_versions IS NOT NULL)
		FROM links l
		JOIN findings f ON f.tenant_id = `+tenant+` AND f.asset_id = l.asset_id AND f.component_id = l.version_id
		LEFT JOIN vulnerabilities v ON v.id = f.vulnerability_id
		WHERE NOT f.asset_out_of_scope AND `+packageVulnCond(ctx, "f", tenant, scope)+`
		GROUP BY 1, 2
		ORDER BY 1, 2`, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("list open package fixes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]vulnerability.PackageFixSibling{}
	for rows.Next() {
		var version string
		var s vulnerability.PackageFixSibling
		var reported, catalog []byte
		if err := rows.Scan(&version, &s.ID, &reported, &catalog); err != nil {
			return nil, fmt.Errorf("scan open package fix: %w", err)
		}
		for _, src := range [][]byte{reported, catalog} {
			var lists [][]string
			_ = json.Unmarshal(src, &lists) // an entry that is no string is left out
			for _, l := range lists {
				s.Fixed = append(s.Fixed, l...)
			}
		}
		out[version] = append(out[version], s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list open package fixes: %w", err)
	}
	return out, nil
}
