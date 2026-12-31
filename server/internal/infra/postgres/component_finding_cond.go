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

// linkAssetJoin joins the assets a, not deleted, of package links s. The
// organization is compared in a form no index serves: without statistics an
// index on it alone looks as good as the key, and every link would read every
// asset of the organization.
const linkAssetJoin = `JOIN assets a ON a.id = s.asset_id AND a.tenant_id IS NOT DISTINCT FROM s.tenant_id AND a.deleted_at IS NULL`

// packageFindingCols are the columns of a finding a package page may read: what
// names, rates and counts a vulnerability, never the code or text of a finding.
const packageFindingCols = `f.id, f.asset_id, f.component_id, f.vulnerability_id, f.cve_id, f.rule_id, f.severity, f.is_in_kev, f.metadata`

// findingsOnLinksSQL are the findings f of a SELECT of packageFindingCols whose
// asset uses their version by a package link of the CTE links (asset_id,
// version_id). An inner join would be read link by link when the database has
// no statistics, as right after a large import: every link times every finding
// of the organization. A full join is always hashed or sorted; COALESCE and
// OFFSET 0 keep the planner from turning it back into an inner one.
func findingsOnLinksSQL(findings string) string {
	return `(SELECT ` + packageFindingCols + ` FROM (SELECT DISTINCT asset_id, version_id, true AS used FROM links) used
		FULL JOIN (` + findings + `) f ON f.asset_id = used.asset_id AND f.component_id = used.version_id
		WHERE COALESCE(used.used AND f.id IS NOT NULL, false) OFFSET 0) f`
}

// linkVersionsCond limits findings f to the versions of the CTE links, for the
// links of one package.
const linkVersionsCond = `f.component_id = ANY (ARRAY(SELECT DISTINCT version_id FROM links))`

// openFixesByVersion returns, per version of the package, one entry for each
// open vulnerability with the fixed versions its findings and the catalog
// name.
func openFixesByVersion(ctx context.Context, q groupQuerier, tenantID, productID shared.ID,
	scope *shared.DataScope) (map[string][]vulnerability.PackageFixSibling, error) {
	args := &sqlArgs{}
	tenant := args.add(tenantID.String())
	product := args.add(productID.String())
	scoped := args.scopeOfLinks("s.asset_id", scope)
	rows, err := q.QueryContext(ctx, `
		WITH links AS (
			SELECT s.asset_id, s.software_version_id AS version_id
			FROM asset_software s
			`+linkAssetJoin+`
			WHERE s.tenant_id = `+tenant+` AND s.product_id = `+product+` AND s.source = 'package'
			  AND s.superseded_at IS NULL`+scoped+`
		)
		SELECT f.component_id::text, `+packageVulnKeySQL+` AS vuln,
		       jsonb_agg(DISTINCT f.metadata->'fixed_versions') FILTER (WHERE jsonb_typeof(f.metadata->'fixed_versions') = 'array'),
		       jsonb_agg(DISTINCT to_jsonb(v.fixed_versions)) FILTER (WHERE v.fixed_versions IS NOT NULL)
		FROM `+findingsOnLinksSQL(`SELECT `+packageFindingCols+` FROM findings f WHERE f.tenant_id = `+tenant+` AND `+linkVersionsCond+`
			AND NOT f.asset_out_of_scope AND `+packageVulnCond(ctx, "f", tenant, scope))+`
		LEFT JOIN vulnerabilities v ON v.id = f.vulnerability_id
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
