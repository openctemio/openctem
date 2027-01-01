package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Every number of open vulnerabilities on the components pages, in the graph
// and in the SBOM export uses packageVulnCond, so one caller reads the same
// number everywhere (docs/specs/component-vulnerability-counts.md).

// packageFindingFactsCond is a finding of these types that counts, in any status:
// not on an out-of-scope asset, not held for checking and not only on a side
// branch.
func packageFindingFactsCond(alias string, types ...vulnerability.FindingType) string {
	names := make([]string, len(types)) // code constants, never input
	for i, t := range types {
		names[i] = "'" + string(t) + "'"
	}
	return "(" + alias + ".finding_type IN (" + strings.Join(names, ", ") + ") AND NOT " +
		alias + ".asset_out_of_scope AND NOT " + alias + ".branch_only AND " +
		vulnerability.NotHeldSQL(alias+".verification_state") + ")"
}

// openPackageFindingCond is packageFindingFactsCond in an open status and
// visible to the caller on ctx (findingViewerCond). Tenant and asset scope are
// the statement's own.
func openPackageFindingCond(ctx context.Context, alias, tenantExpr string, scope *shared.DataScope, types ...vulnerability.FindingType) string {
	return "(" + packageFindingFactsCond(alias, types...) + " AND " + vulnerability.OpenStatusSQL(alias+".status") + " AND " +
		findingViewerCond(ctx, alias, tenantExpr, scope) + ")"
}

// packageVulnCond is an open package vulnerability for the caller on ctx.
func packageVulnCond(ctx context.Context, alias, tenantExpr string, scope *shared.DataScope) string {
	return openPackageFindingCond(ctx, alias, tenantExpr, scope, vulnerability.FindingTypeVulnerability)
}

// packageSeverityRankSQL orders severities, the worst first; it is NULL for info and
// none, which no package figure counts.
const packageSeverityRankSQL = `array_position(ARRAY['critical','high','medium','low']::text[], f.severity::text)`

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
const packageFindingCols = `f.id, f.tenant_id, f.asset_id, f.component_id, f.vulnerability_id, f.cve_id, f.rule_id,
	f.finding_type, f.severity, f.is_in_kev, f.epss_score, f.metadata, f.remediation, f.fix_known`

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

// packageVersionsCond keeps findings f of every version of a product, also one
// that no asset uses any more.
func packageVersionsCond(productExpr string) string {
	return `f.component_id = ANY (ARRAY(SELECT id FROM software_versions WHERE product_id = ` + productExpr + `))`
}

// findingAssetJoin joins the assets a, not deleted, of findings f, in the form
// of linkAssetJoin for the same reason.
const findingAssetJoin = `JOIN assets a ON a.id = f.asset_id AND a.tenant_id IS NOT DISTINCT FROM f.tenant_id AND a.deleted_at IS NULL`

// findingsWithUseSQL are the findings f of a SELECT that names its columns (id,
// asset_id and component_id among them), and in_use: whether the asset of f
// still has the version f is about, by a package link of the product. A full
// join for the reason of findingsOnLinksSQL.
func findingsWithUseSQL(findings, tenantExpr, productExpr string) string {
	return `(SELECT f.*, COALESCE(used.used, false) AS in_use
		FROM (SELECT DISTINCT s.asset_id, s.software_version_id AS version_id, true AS used FROM asset_software s
			WHERE s.tenant_id = ` + tenantExpr + ` AND s.product_id = ` + productExpr + ` AND s.source = 'package' AND s.superseded_at IS NULL) used
		FULL JOIN (` + findings + `) f ON f.asset_id = used.asset_id AND f.component_id = used.version_id
		WHERE COALESCE(f.id IS NOT NULL, false) OFFSET 0) f`
}

// packageVulnFixesSQL aggregates the fixed versions that findings f and
// catalog row v name, as two columns that fixedVersionLists reads.
const packageVulnFixesSQL = `jsonb_agg(DISTINCT f.metadata->'fixed_versions') FILTER (WHERE jsonb_typeof(f.metadata->'fixed_versions') = 'array') AS reported_fixes,
		       jsonb_agg(DISTINCT to_jsonb(v.fixed_versions)) FILTER (WHERE v.fixed_versions IS NOT NULL) AS catalog_fixes`

func fixedVersionLists(columns ...[]byte) []string {
	var out []string
	for _, src := range columns {
		var lists [][]string
		_ = json.Unmarshal(src, &lists) // an entry that is no string is left out
		for _, l := range lists {
			out = append(out, l...)
		}
	}
	return out
}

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
		       `+packageVulnFixesSQL+`
		FROM `+findingsOnLinksSQL(`SELECT `+packageFindingCols+` FROM findings f WHERE f.tenant_id = `+tenant+` AND `+linkVersionsCond+`
			AND `+packageVulnCond(ctx, "f", tenant, scope))+`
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
		s.Fixed = fixedVersionLists(reported, catalog)
		out[version] = append(out[version], s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list open package fixes: %w", err)
	}
	return out, nil
}
