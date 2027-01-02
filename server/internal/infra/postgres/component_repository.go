package postgres

// Software components inventory reads. Design:
// server/docs/rfcs/RFC-070-software-components-inventory.md.
//
// Every query starts from the tenant's package links (asset_software rows
// with source 'package') of live assets and, when a data scope is given,
// only of assets in it; a package, version, path or graph node is visible
// only through such a link.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/component"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// ComponentRepository reads the inventory and, through the embedded package
// writer, records package observations.
type ComponentRepository struct {
	db *DB
	*SoftwarePackageWriter
}

// NewComponentRepository creates a ComponentRepository.
func NewComponentRepository(db *DB) *ComponentRepository {
	return &ComponentRepository{db: db, SoftwarePackageWriter: NewSoftwarePackageWriter(db)}
}

var (
	_ component.Repository   = (*ComponentRepository)(nil)
	_ software.PackageWriter = (*ComponentRepository)(nil)
)

const (
	// pkgKEVExpr: the finding's vulnerability is known exploited.
	pkgKEVExpr = `(COALESCE(f.is_in_kev, false) OR v.cisa_kev_date_added IS NOT NULL)`
	// pkgRiskExpr is the finding's contribution to package risk (0-100):
	// severity floor, +15 known exploited, +10 EPSS >= 0.1, times the asset
	// criticality factor.
	pkgRiskExpr = `LEAST(100, GREATEST(0, ROUND(
		((CASE f.severity WHEN 'critical' THEN 90 WHEN 'high' THEN 70 WHEN 'medium' THEN 40 WHEN 'low' THEN 10 ELSE 0 END)
		 + CASE WHEN ` + pkgKEVExpr + ` THEN 15 ELSE 0 END
		 + CASE WHEN COALESCE(f.epss_score, v.epss_score, 0) >= 0.1 THEN 10 ELSE 0 END)
		* (CASE a.criticality WHEN 'critical' THEN 1.0 WHEN 'high' THEN 0.9 WHEN 'medium' THEN 0.75 WHEN 'low' THEN 0.6 ELSE 0.75 END)
	)))::int`
)

// pkgFixExpr: a fixed version or fix is known for the finding. The finding's
// part is vulnerability.FindingFixKnownSQL, the same as the vulnerabilities
// list's has_fix; the catalog's fixed versions count too.
var pkgFixExpr = `(` + vulnerability.FindingFixKnownSQL("f") + ` OR cardinality(COALESCE(v.fixed_versions, '{}'::text[])) > 0)`

// sqlArgs numbers placeholders as conditions are added.
type sqlArgs struct{ vals []any }

func (a *sqlArgs) add(v any) string {
	a.vals = append(a.vals, v)
	return fmt.Sprintf("$%d", len(a.vals))
}

func (a *sqlArgs) scope(assetExpr string, s *shared.DataScope) string {
	if s == nil {
		return ""
	}
	cond, vals := dataScopeCondAt(assetExpr, s, len(a.vals)+1)
	a.vals = append(a.vals, vals...)
	return " AND " + cond
}

// scopeOfLinks is scope for a read of many package links, or of the findings of
// a package: the same assets, looked up row by row (filterspec.ScopeProbeSQL).
func (a *sqlArgs) scopeOfLinks(assetExpr string, s *shared.DataScope) string {
	if s == nil {
		return ""
	}
	cond, vals := filterspec.ScopeProbeSQL(assetExpr, s, len(a.vals)+1)
	a.vals = append(a.vals, vals...)
	return " AND " + cond
}

const (
	pkgSevCritical = "critical"
	pkgSevHigh     = "high"
	pkgSevMedium   = "medium"
	pkgSevLow      = "low"
	pkgSevInfo     = "info"
)

var packageSeverityCond = map[string]string{
	pkgSevCritical: "COALESCE(pf.critical, 0) > 0",
	pkgSevHigh:     "COALESCE(pf.high, 0) > 0",
	pkgSevMedium:   "COALESCE(pf.medium, 0) > 0",
	pkgSevLow:      "COALESCE(pf.low, 0) > 0",
}

// fewAssets is the most assets for which a read names the caller's assets
// instead of checking every package link of the organization. A variable only
// for the test that compares the two.
var fewAssets = 1000

// fewScopeAssets returns the assets in the caller's data scope when they are at
// most fewAssets, and nil for anyone else. It only makes a read smaller: the
// access rule (filterspec.ScopeProbeSQL) admits no asset outside this list, and
// the statement still checks it.
func fewScopeAssets(ctx context.Context, q groupQuerier, s *shared.DataScope) ([]string, error) {
	if s == nil || s.Unrestricted {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT asset_id::text FROM user_accessible_assets
		WHERE user_id = $1 AND tenant_id = $2 LIMIT $3`, s.UserID.String(), s.TenantID.String(), fewAssets+1)
	if err != nil {
		return nil, fmt.Errorf("list the caller's assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan the caller's asset: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list the caller's assets: %w", err)
	}
	if len(out) > fewAssets {
		return nil, nil
	}
	return out, nil
}

// packagesCTE builds the CTEs every list, facet and summary query reads:
// links (filtered package links), vf (open vulnerabilities and license
// violations on those links, told apart by license) and
// pkgs (one row per package with its aggregates and product filters).
// few are the caller's assets when they are few (fewScopeAssets), else nil.
func packagesCTE(ctx context.Context, f component.Filter, few []string, args *sqlArgs) string {
	tenant := args.add(f.TenantID.String())
	var link strings.Builder
	var vfAsset string // reads the findings of these assets only
	link.WriteString(args.scopeOfLinks("s.asset_id", f.Scope))
	if few != nil {
		mine := " = ANY (" + args.add(pq.Array(few)) + "::uuid[])"
		link.WriteString(" AND s.asset_id" + mine)
		vfAsset = " AND f.asset_id" + mine
	}
	if f.AssetID != nil {
		asset := args.add(f.AssetID.String())
		link.WriteString(" AND s.asset_id = " + asset)
		vfAsset += " AND f.asset_id = " + asset
	}
	if len(f.Relationship) > 0 {
		link.WriteString(" AND s.relationship = ANY(" + args.add(pq.Array(f.Relationship)) + ")")
	}
	if len(f.Scopes) > 0 {
		link.WriteString(" AND COALESCE(s.dep_scope, 'runtime') = ANY(" + args.add(pq.Array(f.Scopes)) + ")")
	}
	if f.OwnerID != nil {
		owner := args.add(f.OwnerID.String())
		link.WriteString(` AND EXISTS (SELECT 1 FROM asset_owners o WHERE o.asset_id = s.asset_id AND (o.user_id = ` + owner +
			` OR o.group_id IN (SELECT gm.group_id FROM group_members gm WHERE gm.user_id = ` + owner + `)))`)
	}

	var prod strings.Builder
	if q := strings.TrimSpace(f.Query); q != "" {
		if p, ok := searchPURL(q); ok {
			// A pasted package URL is an exact package; its version, when it
			// has one, keeps only the links of that version (where is
			// log4j-core 2.14.1?).
			prod.WriteString(" AND p.purl_type = " + args.add(p.Type) + " AND p.purl_namespace = " + args.add(p.Namespace) +
				" AND p.purl_name = " + args.add(p.Name))
			if p.Version != "" {
				link.WriteString(" AND EXISTS (SELECT 1 FROM software_versions sv WHERE sv.id = s.software_version_id AND sv.raw = " +
					args.add(p.Version) + ")")
			}
		} else {
			s := parsePackageSearch(q)
			switch {
			case !hasLetterOrDigit(s.group + s.name):
				// ":" or "@" alone is part of nearly every name; only a package
				// really called that ("-", "_") is an answer.
				prod.WriteString(" AND p.purl_name = " + args.add(s.group+s.name))
			case s.group != "":
				prod.WriteString(" AND p.purl_namespace ILIKE " + args.add("%"+escapeLikePattern(s.group)+"%"))
				if s.name != "" {
					prod.WriteString(" AND p.purl_name ILIKE " + args.add("%"+escapeLikePattern(s.name)+"%"))
				}
			default:
				like := args.add("%" + escapeLikePattern(s.name) + "%")
				whole := ""
				if strings.Contains(s.name, "/") {
					// "@babel/core", "golang.org/x/net": the two parts are stored apart.
					whole = " OR p.purl_namespace || '/' || p.purl_name ILIKE " + like
				}
				prod.WriteString(" AND (p.name ILIKE " + like + " OR p.purl_name ILIKE " + like + " OR p.purl_namespace ILIKE " + like + whole + ")")
			}
			if s.version != "" {
				// "4.17" also finds 4.17.15, never 4.170; Go versions carry a v.
				v := args.add(s.version)
				under := args.add(escapeLikePattern(s.version) + ".%")
				link.WriteString(" AND EXISTS (SELECT 1 FROM software_versions sv WHERE sv.id = s.software_version_id" +
					" AND (ltrim(sv.raw, 'v') = " + v + " OR ltrim(sv.raw, 'v') LIKE " + under + "))")
			}
		}
	}
	if len(f.PURLTypes) > 0 {
		prod.WriteString(" AND p.purl_type = ANY(" + args.add(pq.Array(f.PURLTypes)) + ")")
	}
	if len(f.Licenses) > 0 {
		prod.WriteString(" AND COALESCE(plic.licenses, '{}'::text[]) && " + args.add(pq.Array(f.Licenses)) + "::text[]")
	}
	if len(f.Severities) > 0 {
		conds := make([]string, 0, len(f.Severities))
		for _, s := range f.Severities {
			// A fixed condition looked up by the value: the request value
			// is only a key, never copied into the statement.
			if c, ok := packageSeverityCond[s]; ok {
				conds = append(conds, c)
			}

		}
		if len(conds) > 0 {
			prod.WriteString(" AND (" + strings.Join(conds, " OR ") + ")")
		}
	}
	boolCond := func(b *bool, expr string) {
		if b == nil {
			return
		}
		if *b {
			prod.WriteString(" AND " + expr)
		} else {
			prod.WriteString(" AND NOT " + expr)
		}
	}
	boolCond(f.KEV, "(COALESCE(pf.kev, 0) > 0)")
	boolCond(f.HasFix, "COALESCE(pf.fix, false)")
	boolCond(f.HasVulns, "(COALESCE(pf.open_vulns, 0) > 0)")

	return `
		WITH links AS (
			SELECT s.id, s.asset_id, s.product_id, s.software_version_id AS version_id, s.relationship,
			       s.dep_scope, s.licenses, s.first_seen_at, s.last_seen_at
			FROM asset_software s
			` + linkAssetJoin + `
			WHERE s.tenant_id = ` + tenant + ` AND s.source = 'package' AND s.superseded_at IS NULL` + link.String() + `
		), vf AS (
			SELECT sv.product_id, f.component_id AS version_id, ` + packageVulnKeySQL + ` AS vuln, ` + packageSeverityRankSQL + ` AS sev,
			       f.finding_type = '` + string(vulnerability.FindingTypeLicense) + `' AS license,
			       ` + pkgKEVExpr + ` AS kev, ` + pkgFixExpr + ` AS fix, ` + pkgRiskExpr + ` AS risk
			FROM ` + findingsOnLinksSQL(`SELECT `+packageFindingCols+` FROM findings f WHERE f.tenant_id = `+tenant+` AND f.component_id IS NOT NULL
				AND `+openPackageFindingCond(ctx, "f", tenant, f.Scope, vulnerability.FindingTypeVulnerability, vulnerability.FindingTypeLicense)+vfAsset) + `
			JOIN software_versions sv ON sv.id = f.component_id
			JOIN assets a ON a.id = f.asset_id
			LEFT JOIN vulnerabilities v ON v.id = f.vulnerability_id
		), pl AS (
			SELECT product_id, count(DISTINCT version_id) AS versions, count(DISTINCT asset_id) AS assets,
			       count(*) FILTER (WHERE relationship = 'direct') AS direct_links,
			       count(*) FILTER (WHERE relationship = 'transitive') AS transitive_links,
			       min(first_seen_at) AS first_seen_at, max(last_seen_at) AS last_seen_at
			FROM links GROUP BY product_id
		), plic AS (
			SELECT product_id, array_agg(DISTINCT lic ORDER BY lic) AS licenses
			FROM links, unnest(licenses) AS lic GROUP BY product_id
		), pv AS (
			-- One row per vulnerability of a package, on however many assets,
			-- with the worst severity its findings have.
			SELECT product_id, license, min(sev) AS sev, bool_or(kev) AS kev, bool_or(fix) AS fix, max(risk) AS risk,
			       count(*) AS findings
			FROM vf GROUP BY product_id, license, vuln
		), pf AS (
			SELECT product_id,
			       count(*) FILTER (WHERE NOT license AND sev = 1) AS critical,
			       count(*) FILTER (WHERE NOT license AND sev = 2) AS high,
			       count(*) FILTER (WHERE NOT license AND sev = 3) AS medium,
			       count(*) FILTER (WHERE NOT license AND sev = 4) AS low,
			       count(*) FILTER (WHERE NOT license AND kev) AS kev, bool_or(fix) FILTER (WHERE NOT license) AS fix,
			       max(risk) FILTER (WHERE NOT license) AS risk,
			       count(*) FILTER (WHERE NOT license) AS open_vulns,
			       COALESCE(sum(findings) FILTER (WHERE NOT license), 0) AS open_findings,
			       COALESCE(sum(findings) FILTER (WHERE license), 0) AS license_violations
			FROM pv GROUP BY product_id
		), pkgs AS (
			SELECT p.id, p.name, COALESCE(p.purl_namespace, '') AS namespace, p.purl_type, p.purl_name,
			       pl.versions, pl.assets, pl.direct_links, pl.transitive_links, pl.first_seen_at, pl.last_seen_at,
			       COALESCE(plic.licenses, '{}'::text[]) AS licenses,
			       COALESCE(pf.critical, 0) AS critical, COALESCE(pf.high, 0) AS high,
			       COALESCE(pf.medium, 0) AS medium, COALESCE(pf.low, 0) AS low,
			       COALESCE(pf.kev, 0) AS kev, COALESCE(pf.fix, false) AS fix, COALESCE(pf.risk, 0) AS risk,
			       COALESCE(pf.open_vulns, 0) AS open_vulns, COALESCE(pf.open_findings, 0) AS open_findings,
			       COALESCE(pf.license_violations, 0) AS license_violations
			FROM pl
			JOIN software_products p ON p.id = pl.product_id AND (p.tenant_id IS NULL OR p.tenant_id = ` + tenant + `)
			LEFT JOIN plic ON plic.product_id = pl.product_id
			LEFT JOIN pf ON pf.product_id = pl.product_id
			WHERE p.purl_type IS NOT NULL` + prod.String() + `
		)`
}

// packageSearch is a typed package search taken apart. Empty parts do not
// narrow the search; one of group and name is always set.
type packageSearch struct{ group, name, version string }

// parsePackageSearch reads the ways people write a package: "log4j-core",
// "log4j-core 2.14.1", "lodash@4.17.15", "@babel/core@7.0.0",
// "org.example:lib" and "org.example:lib:1.0".
func parsePackageSearch(q string) packageSearch {
	q = strings.TrimSpace(q)
	s := packageSearch{name: q}
	if i := strings.LastIndexAny(q, " \t"); i > 0 && looksLikeVersion(q[i+1:]) {
		s.name, s.version = strings.TrimSpace(q[:i]), q[i+1:]
	} else if i := strings.LastIndexByte(q, '@'); i > 0 {
		// Not at 0: that is the scope of an npm package.
		s.name, s.version = q[:i], q[i+1:]
	}
	if parts := strings.Split(s.name, ":"); len(parts) == 2 || (len(parts) == 3 && s.version == "") {
		s.group, s.name = parts[0], parts[1]
		if len(parts) == 3 {
			s.version = parts[2]
		}
	}
	s.version = strings.TrimPrefix(strings.TrimSpace(s.version), "v")
	return s
}

func hasLetterOrDigit(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) })
}

func looksLikeVersion(s string) bool {
	s = strings.TrimPrefix(s, "v")
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

// searchPURL reads a search text as a package URL, canonicalised the way
// the catalog stores packages; false when it is not one (the text then
// matches names).
func searchPURL(q string) (software.PURL, bool) {
	if len(q) < 4 || !strings.EqualFold(q[:4], "pkg:") {
		return software.PURL{}, false
	}
	p, err := software.ParsePURL(q)
	if err != nil {
		return software.PURL{}, false
	}
	return p, true
}

func packageOrder(sortKey string) string {
	desc := strings.HasPrefix(sortKey, "-")
	key := strings.TrimPrefix(sortKey, "-")
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	switch key {
	case "name":
		return "lower(name) " + dir + ", id"
	case "assets":
		return "assets " + dir + ", lower(name), id"
	case "versions":
		return "versions " + dir + ", lower(name), id"
	case "vulns":
		return "(critical * 1000000 + high * 10000 + medium * 100 + low) " + dir + ", lower(name), id"
	case "last_seen":
		return "last_seen_at " + dir + ", id"
	default: // risk, the default view: the most urgent first
		if key == "risk" && !desc {
			return "risk ASC, lower(name), id"
		}
		return "risk DESC, (critical * 1000000 + high * 10000 + medium * 100 + low) DESC, assets DESC, lower(name), id"
	}
}

// ListPackages returns one page of packages. The count and the page run
// in one read-only transaction with the interactive read timeout.
func (r *ComponentRepository) ListPackages(ctx context.Context, f component.Filter, page pagination.Pagination) (pagination.Result[component.Package], error) {
	empty := pagination.NewResult([]component.Package{}, 0, page)
	tx, err := beginRead(ctx, r.db.DB, interactiveReadTimeout)
	if err != nil {
		return empty, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := listPackages(ctx, tx, f, page)
	if err != nil {
		return empty, componentTimeout(ctx, err)
	}
	return res, tx.Commit()
}

// componentTimeout maps a statement timeout to component.ErrQueryTimeout.
func componentTimeout(ctx context.Context, err error) error {
	return readTimeout(ctx, readComponents, component.ErrQueryTimeout, err)
}

func listPackages(ctx context.Context, q groupQuerier, f component.Filter, page pagination.Pagination) (pagination.Result[component.Package], error) {
	empty := pagination.NewResult([]component.Package{}, 0, page)
	few, err := fewScopeAssets(ctx, q, f.Scope)
	if err != nil {
		return empty, err
	}
	args := &sqlArgs{}
	cte := packagesCTE(ctx, f, few, args)
	var total int64
	if err := q.QueryRowContext(ctx, cte+` SELECT count(*) FROM pkgs`, args.vals...).Scan(&total); err != nil {
		return empty, fmt.Errorf("count packages: %w", err)
	}
	if total == 0 {
		return empty, nil
	}
	limit, offset := args.add(page.Limit()), args.add(page.Offset())
	rows, err := q.QueryContext(ctx, cte+`
		SELECT id, name, namespace, purl_type, purl_name, versions, assets, direct_links, transitive_links,
		       critical, high, medium, low, kev, fix, licenses, risk, open_vulns, open_findings, license_violations, first_seen_at, last_seen_at
		FROM pkgs ORDER BY `+packageOrder(f.Sort)+` LIMIT `+limit+` OFFSET `+offset, args.vals...)
	if err != nil {
		return empty, fmt.Errorf("list packages: %w", err)
	}
	defer rows.Close()
	out := []component.Package{}
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return empty, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return empty, fmt.Errorf("list packages: %w", err)
	}
	return pagination.NewResult(out, total, page), nil
}

func scanPackage(row rowScanner) (component.Package, error) {
	var p component.Package
	var purlName string
	var lic pq.StringArray
	if err := row.Scan(&p.ID, &p.Name, &p.Namespace, &p.PURLType, &purlName, &p.VersionsInUse, &p.Assets,
		&p.DirectLinks, &p.TransitiveLinks, &p.Vulnerabilities.Critical, &p.Vulnerabilities.High,
		&p.Vulnerabilities.Medium, &p.Vulnerabilities.Low, &p.KEV, &p.FixAvailable, &lic, &p.RiskScore, &p.OpenVulnerabilities, &p.OpenFindings, &p.LicenseViolations,
		&p.FirstSeenAt, &p.LastSeenAt); err != nil {
		return p, fmt.Errorf("scan package: %w", err)
	}
	p.Licenses = []string(lic)
	if p.Licenses == nil {
		p.Licenses = []string{}
	}
	p.Ecosystem = software.EcosystemForType(p.PURLType)
	p.PURL = software.PURL{Type: p.PURLType, Namespace: p.Namespace, Name: purlName}.Base()
	return p, nil
}

// PackageFacets returns the facet values of the filtered package set.
// facetEcosystem is the ecosystem facet's key (its values are mapped from
// the package URL type).
const facetEcosystem = "ecosystem"

func (r *ComponentRepository) PackageFacets(ctx context.Context, f component.Filter) (component.Facets, error) {
	// One statement: the package set (packagesCTE) is computed once and
	// every facet reads it, instead of one statement per facet each
	// recomputing it. Each branch returns (facet key, value, count,
	// position in its facet). The body is one constant literal after the
	// CTE; no request text reaches it and every value is bound in args.
	tx, err := beginRead(ctx, r.db.DB, interactiveReadTimeout)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	few, err := fewScopeAssets(ctx, tx, f.Scope)
	if err != nil {
		return nil, componentTimeout(ctx, err)
	}
	args := &sqlArgs{}
	//nolint:gosec // G202: the package CTE and the facet body are constants; every value is bound in args
	query := packagesCTE(ctx, f, few, args) + `
		SELECT * FROM (
			SELECT 'ecosystem'::text AS k, x.v::text, x.n::bigint, x.o::bigint FROM (
				SELECT purl_type, count(*), row_number() OVER (ORDER BY count(*) DESC, purl_type)
				FROM pkgs GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 50) AS x(v, n, o) WHERE x.v IS NOT NULL
			UNION ALL
			SELECT 'license', x.v::text, x.n::bigint, x.o::bigint FROM (
				SELECT lic, count(*), row_number() OVER (ORDER BY count(*) DESC, lic)
				FROM pkgs, unnest(licenses) AS lic GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 30) AS x(v, n, o) WHERE x.v IS NOT NULL
			UNION ALL
			SELECT 'severity', x.v::text, x.n::bigint, x.o::bigint FROM (
				SELECT s, n, o FROM (
					SELECT 'critical' AS s, count(*) FILTER (WHERE critical > 0) AS n, 1 AS o FROM pkgs
					UNION ALL SELECT 'high', count(*) FILTER (WHERE high > 0), 2 FROM pkgs
					UNION ALL SELECT 'medium', count(*) FILTER (WHERE medium > 0), 3 FROM pkgs
					UNION ALL SELECT 'low', count(*) FILTER (WHERE low > 0), 4 FROM pkgs) y WHERE n > 0) AS x(v, n, o) WHERE x.v IS NOT NULL
			UNION ALL
			SELECT 'kev', x.v::text, x.n::bigint, x.o::bigint FROM (
				SELECT 'true', count(*), 1 FROM pkgs WHERE kev > 0 HAVING count(*) > 0) AS x(v, n, o) WHERE x.v IS NOT NULL
			UNION ALL
			SELECT 'has_fix', x.v::text, x.n::bigint, x.o::bigint FROM (
				SELECT 'true', count(*), 1 FROM pkgs WHERE fix HAVING count(*) > 0) AS x(v, n, o) WHERE x.v IS NOT NULL
			UNION ALL
			SELECT 'relationship', x.v::text, x.n::bigint, x.o::bigint FROM (
				SELECT l.relationship, count(DISTINCT l.product_id), row_number() OVER (ORDER BY count(DISTINCT l.product_id) DESC, l.relationship)
				FROM links l JOIN pkgs ON pkgs.id = l.product_id GROUP BY 1) AS x(v, n, o) WHERE x.v IS NOT NULL
			UNION ALL
			SELECT 'scope', x.v::text, x.n::bigint, x.o::bigint FROM (
				SELECT COALESCE(l.dep_scope, 'runtime'), count(DISTINCT l.product_id), row_number() OVER (ORDER BY count(DISTINCT l.product_id) DESC, COALESCE(l.dep_scope, 'runtime'))
				FROM links l JOIN pkgs ON pkgs.id = l.product_id GROUP BY 1) AS x(v, n, o) WHERE x.v IS NOT NULL
		) facets ORDER BY 1, 4`
	keys := []string{facetEcosystem, "license", auditKeySeverity, "kev", "has_fix", "relationship", "scope"}

	rows, err := tx.QueryContext(ctx, query, args.vals...)
	if err != nil {
		return nil, componentTimeout(ctx, fmt.Errorf("component facets: %w", err))
	}
	defer rows.Close()
	out := component.Facets{}
	for _, k := range keys {
		out[k] = []component.FacetValue{}
	}
	for rows.Next() {
		var (
			key string
			v   component.FacetValue
			pos int64
		)
		if err := rows.Scan(&key, &v.Value, &v.Count, &pos); err != nil {
			return nil, fmt.Errorf("scan component facet: %w", err)
		}
		if key == facetEcosystem {
			v.Value = software.EcosystemForType(v.Value)
		}
		out[key] = append(out[key], v)
	}
	if err := rows.Err(); err != nil {
		return nil, componentTimeout(ctx, fmt.Errorf("component facets: %w", err))
	}
	return out, nil
}

// queryIDs runs a query returning one text column.
func (r *ComponentRepository) queryIDs(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Summary returns the KPI strip for the filter.
func (r *ComponentRepository) Summary(ctx context.Context, f component.Filter) (component.Summary, error) {
	var s component.Summary
	tx, err := beginRead(ctx, r.db.DB, interactiveReadTimeout)
	if err != nil {
		return s, err
	}
	defer func() { _ = tx.Rollback() }()
	few, err := fewScopeAssets(ctx, tx, f.Scope)
	if err != nil {
		return s, componentTimeout(ctx, err)
	}
	args := &sqlArgs{}
	cte := packagesCTE(ctx, f, few, args)
	err = tx.QueryRowContext(ctx, cte+`
		SELECT count(*),
		       (SELECT count(DISTINCT l.version_id) FROM links l JOIN pkgs ON pkgs.id = l.product_id),
		       (SELECT count(DISTINCT l.asset_id) FROM links l JOIN pkgs ON pkgs.id = l.product_id),
		       count(*) FILTER (WHERE open_vulns > 0),
		       count(*) FILTER (WHERE kev > 0),
		       count(*) FILTER (WHERE fix),
		       count(*) FILTER (WHERE license_violations > 0)
		FROM pkgs`, args.vals...).Scan(&s.Packages, &s.Versions, &s.Assets, &s.VulnerablePackages, &s.KEVPackages, &s.FixablePackages, &s.LicenseViolations)
	if err != nil {
		return s, componentTimeout(ctx, fmt.Errorf("component summary: %w", err))
	}
	return s, tx.Commit()
}

// GetPackage returns a package visible through an in-scope link.
func (r *ComponentRepository) GetPackage(ctx context.Context, tenantID, productID shared.ID, scope *shared.DataScope) (*component.PackageDetail, error) {
	return getPackage(ctx, r.db, tenantID, productID, scope)
}

func getPackage(ctx context.Context, q groupQuerier, tenantID, productID shared.ID, scope *shared.DataScope) (*component.PackageDetail, error) {
	few, err := fewScopeAssets(ctx, q, scope)
	if err != nil {
		return nil, err
	}
	args := &sqlArgs{}
	cte := packagesCTE(ctx, component.Filter{TenantID: tenantID, Scope: scope}, few, args)
	id := args.add(productID.String())
	row := q.QueryRowContext(ctx, cte+`
		SELECT pkgs.id, pkgs.name, pkgs.namespace, pkgs.purl_type, pkgs.purl_name, versions, assets, direct_links,
		       transitive_links, critical, high, medium, low, kev, fix, licenses, risk, open_vulns, open_findings, license_violations, first_seen_at, last_seen_at,
		       p.tenant_id IS NULL, COALESCE(p.description, ''), COALESCE(p.homepage, '')
		FROM pkgs JOIN software_products p ON p.id = pkgs.id
		WHERE pkgs.id = `+id, args.vals...)
	var d component.PackageDetail
	var purlName string
	var lic pq.StringArray
	err = row.Scan(&d.ID, &d.Name, &d.Namespace, &d.PURLType, &purlName, &d.VersionsInUse, &d.Assets,
		&d.DirectLinks, &d.TransitiveLinks, &d.Vulnerabilities.Critical, &d.Vulnerabilities.High,
		&d.Vulnerabilities.Medium, &d.Vulnerabilities.Low, &d.KEV, &d.FixAvailable, &lic, &d.RiskScore, &d.OpenVulnerabilities, &d.OpenFindings, &d.LicenseViolations,
		&d.FirstSeenAt, &d.LastSeenAt, &d.Global, &d.Description, &d.Homepage)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, component.ErrComponentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get package: %w", err)
	}
	d.Licenses = []string(lic)
	if d.Licenses == nil {
		d.Licenses = []string{}
	}
	d.Ecosystem = software.EcosystemForType(d.PURLType)
	d.PURL = software.PURL{Type: d.PURLType, Namespace: d.Namespace, Name: purlName}.Base()
	d.NotInUseFindings, err = countNotInUse(ctx, q, tenantID, productID, scope)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// countNotInUse counts the open vulnerability findings of the package on assets
// that no longer have the version: still open, so shown, but in no package
// figure, which are about the links in use.
func countNotInUse(ctx context.Context, q groupQuerier, tenantID, productID shared.ID, scope *shared.DataScope) (int, error) {
	args := &sqlArgs{}
	tenant := args.add(tenantID.String())
	product := args.add(productID.String())
	scoped := args.scopeOfLinks("f.asset_id", scope)
	var n int
	err := q.QueryRowContext(ctx, `
		SELECT count(*) FROM `+findingsWithUseSQL(`SELECT f.id, f.asset_id, f.component_id FROM findings f
			`+findingAssetJoin+`
			WHERE f.tenant_id = `+tenant+` AND `+packageVersionsCond(product)+scoped+`
			  AND `+packageVulnCond(ctx, "f", tenant, scope), tenant, product)+`
		WHERE NOT f.in_use`, args.vals...).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count findings of a package no longer in use: %w", err)
	}
	return n, nil
}

// ListVersions lists the in-scope versions of a package, newest-seen first.
func (r *ComponentRepository) ListVersions(ctx context.Context, tenantID, productID shared.ID, scope *shared.DataScope) ([]component.Version, error) {
	return listVersions(ctx, r.db, tenantID, productID, scope)
}

func listVersions(ctx context.Context, q groupQuerier, tenantID, productID shared.ID, scope *shared.DataScope) ([]component.Version, error) {
	args := &sqlArgs{}
	tenant := args.add(tenantID.String())
	product := args.add(productID.String())
	scoped := args.scopeOfLinks("s.asset_id", scope)
	rows, err := q.QueryContext(ctx, `
		WITH links AS (
			SELECT s.asset_id, s.software_version_id AS version_id, s.licenses, s.first_seen_at, s.last_seen_at
			FROM asset_software s
			`+linkAssetJoin+`
			WHERE s.tenant_id = `+tenant+` AND s.product_id = `+product+` AND s.source = 'package'
			  AND s.superseded_at IS NULL`+scoped+`
		), vf AS (
			SELECT f.component_id AS version_id, `+packageVulnKeySQL+` AS vuln, `+packageSeverityRankSQL+` AS sev, `+pkgKEVExpr+` AS kev,
			       COALESCE(v.fixed_versions, '{}'::text[]) AS fixed
			FROM `+findingsOnLinksSQL(`SELECT `+packageFindingCols+` FROM findings f WHERE f.tenant_id = `+tenant+` AND `+linkVersionsCond+`
				AND `+packageVulnCond(ctx, "f", tenant, scope))+`
			LEFT JOIN vulnerabilities v ON v.id = f.vulnerability_id
		), vv AS (
			SELECT version_id, min(sev) AS sev, bool_or(kev) AS kev, count(*) AS findings FROM vf GROUP BY version_id, vuln
		)
		SELECT sv.id, sv.raw, COALESCE(sv.purl, ''), count(DISTINCT l.asset_id),
		       (SELECT count(*) FROM vv WHERE vv.version_id = sv.id AND sev = 1),
		       (SELECT count(*) FROM vv WHERE vv.version_id = sv.id AND sev = 2),
		       (SELECT count(*) FROM vv WHERE vv.version_id = sv.id AND sev = 3),
		       (SELECT count(*) FROM vv WHERE vv.version_id = sv.id AND sev = 4),
		       (SELECT count(*) FROM vv WHERE vv.version_id = sv.id AND kev),
		       (SELECT count(*) FROM vv WHERE vv.version_id = sv.id),
		       (SELECT COALESCE(sum(findings), 0) FROM vv WHERE vv.version_id = sv.id),
		       COALESCE((SELECT array_agg(DISTINCT fv) FROM vf, unnest(vf.fixed) AS fv WHERE vf.version_id = sv.id), '{}'::text[]),
		       COALESCE((SELECT array_agg(DISTINCT lic ORDER BY lic) FROM links l2, unnest(l2.licenses) AS lic WHERE l2.version_id = sv.id), '{}'::text[]),
		       min(l.first_seen_at), max(l.last_seen_at)
		FROM links l
		JOIN software_versions sv ON sv.id = l.version_id
		GROUP BY sv.id, sv.raw, sv.purl
		ORDER BY max(l.last_seen_at) DESC, sv.raw DESC
		LIMIT 500`, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("list package versions: %w", err)
	}
	defer rows.Close()
	out := []component.Version{}
	for rows.Next() {
		var v component.Version
		var fixed, lic pq.StringArray
		if err := rows.Scan(&v.ID, &v.Version, &v.PURL, &v.Assets, &v.Vulnerabilities.Critical,
			&v.Vulnerabilities.High, &v.Vulnerabilities.Medium, &v.Vulnerabilities.Low, &v.KEV, &v.OpenVulnerabilities, &v.OpenFindings, &fixed, &lic,
			&v.FirstSeenAt, &v.LastSeenAt); err != nil {
			return nil, fmt.Errorf("scan package version: %w", err)
		}
		v.FixedVersions = component.SortVersions([]string(fixed))
		v.Licenses = nonNilStrings([]string(lic))
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list package versions: %w", err)
	}
	open, err := openFixesByVersion(ctx, q, tenantID, productID, scope)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Upgrade = upgradeAdvice(out[i], open[out[i].ID])
	}
	return out, nil
}

// upgradeAdvice is the advice for one version, nil when nothing is open.
func upgradeAdvice(v component.Version, open []vulnerability.PackageFixSibling) *component.UpgradeAdvice {
	purl, _ := software.ParsePURL(v.PURL) // no package URL: read as a library
	a := vulnerability.AdvisePackageFix(purl.Type, v.Version, open)
	if a.Open == 0 {
		return nil
	}
	return &component.UpgradeAdvice{
		Version: a.Version, Breaking: a.Breaking, Complete: a.Complete(), Open: a.Open, Fixes: a.Fixes,
		OtherVersion: a.OtherVersion, NoKnownFix: a.NoKnownFix, NotComparable: a.NotComparable, OnlyOlder: a.OnlyOlder,
		CompleteVersion: a.CompleteVersion, CompleteBreaking: a.CompleteBreaking, CompleteFixes: a.CompleteFixes,
	}
}

// usageSelect reads package links with the open vulnerabilities the caller sees
// on each.
func usageSelect(ctx context.Context, scope *shared.DataScope) string {
	return `
	SELECT s.id, a.id, a.name, a.asset_type, COALESCE(a.criticality, ''), p.id, p.name, p.purl_type,
	       sv.id, sv.raw, COALESCE(sv.purl, ''), COALESCE(s.relationship, 'unknown'), COALESCE(s.dep_scope, ''),
	       s.location, s.depth, COALESCE(s.channel, ''), s.licenses,
	       (SELECT count(*) FROM findings f WHERE f.tenant_id = s.tenant_id AND f.asset_id = s.asset_id
	          AND f.component_id = s.software_version_id AND ` + packageVulnCond(ctx, "f", "s.tenant_id", scope) + `),
	       s.first_seen_at, s.last_seen_at
	FROM asset_software s
	` + linkAssetJoin + `
	JOIN software_products p ON p.id = s.product_id
	JOIN software_versions sv ON sv.id = s.software_version_id`
}

func scanUsage(row rowScanner) (component.Usage, error) {
	var u component.Usage
	var depth sql.NullInt64
	var lic pq.StringArray
	var ptype string
	if err := scanNullAsZero(row, &u.LinkID, &u.AssetID, &u.AssetName, &u.AssetType, &u.Criticality, &u.ProductID, &u.Name,
		&ptype, &u.VersionID, &u.Version, &u.PURL, &u.Relationship, &u.Scope, &u.Location, &depth, &u.Channel,
		&lic, &u.OpenFindings, &u.FirstSeenAt, &u.LastSeenAt); err != nil {
		return u, fmt.Errorf("scan package usage: %w", err)
	}
	u.Ecosystem = software.EcosystemForType(ptype)
	if depth.Valid {
		d := int(depth.Int64)
		u.Depth = &d
	}
	u.Licenses = nonNilStrings([]string(lic))
	return u, nil
}

func (r *ComponentRepository) listUsages(ctx context.Context, where string, args *sqlArgs, scope *shared.DataScope, page pagination.Pagination,
	order string) (pagination.Result[component.Usage], error) {
	empty := pagination.NewResult([]component.Usage{}, 0, page)
	var total int64
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM asset_software s
		`+linkAssetJoin+`
		JOIN software_versions sv ON sv.id = s.software_version_id `+where, args.vals...).Scan(&total); err != nil {
		return empty, fmt.Errorf("count package usages: %w", err)
	}
	if total == 0 {
		return empty, nil
	}
	limit, offset := args.add(page.Limit()), args.add(page.Offset())
	rows, err := r.db.QueryContext(ctx, usageSelect(ctx, scope)+" "+where+" ORDER BY "+order+" LIMIT "+limit+" OFFSET "+offset, args.vals...)
	if err != nil {
		return empty, fmt.Errorf("list package usages: %w", err)
	}
	defer rows.Close()
	out := []component.Usage{}
	for rows.Next() {
		u, err := scanUsage(rows)
		if err != nil {
			return empty, err
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return empty, fmt.Errorf("list package usages: %w", err)
	}
	return pagination.NewResult(out, total, page), nil
}

// ListUsages lists where a package is used, in scope.
func (r *ComponentRepository) ListUsages(ctx context.Context, tenantID, productID shared.ID, f component.UsageFilter,
	scope *shared.DataScope, page pagination.Pagination) (pagination.Result[component.Usage], error) {
	args := &sqlArgs{}
	where := "WHERE s.tenant_id = " + args.add(tenantID.String()) + " AND s.product_id = " + args.add(productID.String()) +
		" AND s.source = 'package' AND s.superseded_at IS NULL" + args.scopeOfLinks("s.asset_id", scope)
	if f.VersionID != nil {
		where += " AND s.software_version_id = " + args.add(f.VersionID.String())
	}
	if len(f.Relationship) > 0 {
		where += " AND s.relationship = ANY(" + args.add(pq.Array(f.Relationship)) + ")"
	}
	if len(f.Scopes) > 0 {
		where += " AND COALESCE(s.dep_scope, 'runtime') = ANY(" + args.add(pq.Array(f.Scopes)) + ")"
	}
	order := `CASE a.criticality WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,
		a.name, sv.raw, s.location`
	return r.listUsages(ctx, where, args, scope, page, order)
}

// ListAssetPackages lists one asset's package links.
func (r *ComponentRepository) ListAssetPackages(ctx context.Context, tenantID, assetID shared.ID, page pagination.Pagination) (pagination.Result[component.Usage], error) {
	args := &sqlArgs{}
	where := "WHERE s.tenant_id = " + args.add(tenantID.String()) + " AND s.asset_id = " + args.add(assetID.String()) +
		" AND s.source = 'package' AND s.superseded_at IS NULL"
	return r.listUsages(ctx, where, args, nil, page, "COALESCE(s.depth, 99), lower(sv.purl), s.location")
}

// ListVulnerabilities lists the vulnerabilities of a package's in-scope
// findings, grouped across versions: the open ones, and with includeResolved
// the closed ones too. The open count is about the links in use, like every
// other package figure; open findings on an asset that no longer has the
// version are counted apart (NotInUseFindings).
func (r *ComponentRepository) ListVulnerabilities(ctx context.Context, tenantID, productID shared.ID, includeResolved bool,
	scope *shared.DataScope, page pagination.Pagination) (pagination.Result[component.Vulnerability], error) {
	return listPackageVulnerabilities(ctx, r.db, tenantID, productID, includeResolved, scope, page)
}

func listPackageVulnerabilities(ctx context.Context, q groupQuerier, tenantID, productID shared.ID, includeResolved bool,
	scope *shared.DataScope, page pagination.Pagination) (pagination.Result[component.Vulnerability], error) {
	empty := pagination.NewResult([]component.Vulnerability{}, 0, page)
	args := &sqlArgs{}
	tenant := args.add(tenantID.String())
	product := args.add(productID.String())
	scoped := args.scopeOfLinks("f.asset_id", scope)
	open := packageVulnCond(ctx, "f", tenant, scope)
	visible, isOpen := open, sqlTrue
	if includeResolved {
		isOpen = open
		visible = packageFindingFactsCond("f", vulnerability.FindingTypeVulnerability) + " AND " + findingViewerCond(ctx, "f", tenant, scope)
	}
	from := `
			FROM ` + findingsWithUseSQL(`SELECT `+packageFindingCols+`, f.title, `+findingMessageSQL+` AS message, f.cvss_score, f.vex_status, f.vex_at,
				f.first_detected_at, f.last_seen_at, `+isOpen+` AS is_open
				FROM findings f
				`+findingAssetJoin+`
				WHERE f.tenant_id = `+tenant+` AND `+packageVersionsCond(product)+scoped+` AND `+visible, tenant, product) + `
			JOIN software_versions sv ON sv.id = f.component_id
			LEFT JOIN vulnerabilities v ON v.id = f.vulnerability_id`
	var total int64
	if err := q.QueryRowContext(ctx, `SELECT count(DISTINCT `+packageVulnKeySQL+`)`+from, args.vals...).Scan(&total); err != nil {
		return empty, fmt.Errorf("count package vulnerabilities: %w", err)
	}
	if total == 0 {
		return empty, nil
	}
	limit, offset := args.add(page.Limit()), args.add(page.Offset())
	rows, err := q.QueryContext(ctx, `
		SELECT COALESCE(min(v.id::text), ''), `+packageVulnKeySQL+` AS vuln,
		       bool_or(COALESCE(NULLIF(v.cve_id, ''), NULLIF(f.cve_id, ''), NULLIF(f.rule_id, '')) IS NOT NULL) AS named,
		       COALESCE(min(NULLIF(v.title, '')), min(COALESCE(NULLIF(f.title, ''), f.message)), ''),
		       (ARRAY['critical','high','medium','low','info']::text[])[min(`+packageSeverityRankSQL+`)],
		       COALESCE(max(f.cvss_score), max(v.cvss_score)) AS cvss, COALESCE(max(f.epss_score), max(v.epss_score)),
		       bool_or(`+pkgKEVExpr+`) AS kev, `+packageVulnFixesSQL+`,
		       array_agg(DISTINCT sv.raw), count(DISTINCT f.asset_id) AS assets,
		       count(*) FILTER (WHERE f.is_open AND f.in_use),
		       count(*) FILTER (WHERE f.is_open AND NOT f.in_use),
		       count(*),
		       COALESCE((array_agg(f.vex_status ORDER BY f.vex_at DESC NULLS LAST) FILTER (WHERE f.vex_status IS NOT NULL))[1], ''),
		       min(f.first_detected_at), max(f.last_seen_at)`+from+`
			GROUP BY 2
		ORDER BY min(`+packageSeverityRankSQL+`) NULLS LAST,
		         kev DESC, cvss DESC NULLS LAST, assets DESC, vuln
		LIMIT `+limit+` OFFSET `+offset, args.vals...)
	if err != nil {
		return empty, fmt.Errorf("list package vulnerabilities: %w", err)
	}
	defer rows.Close()
	out := []component.Vulnerability{}
	for rows.Next() {
		var v component.Vulnerability
		var key string
		var named bool
		var severity sql.NullString
		var cvss, epss sql.NullFloat64
		var reported, catalog []byte
		var affected pq.StringArray
		if err := rows.Scan(&v.VulnerabilityID, &key, &named, shown(&v.Title), &severity, &cvss, &epss, &v.InCISAKEV,
			&reported, &catalog, &affected, &v.AffectedAssetsCount, &v.OpenFindingCount, &v.NotInUseFindings,
			&v.TotalFindingCount, &v.VEXStatus, &v.FirstDetectedAt, &v.LastSeenAt); err != nil {
			return empty, fmt.Errorf("scan package vulnerability: %w", err)
		}
		switch {
		case strings.HasPrefix(key, "CVE-"):
			v.CVEID = key
		case named:
			v.AdvisoryID = key
		}
		v.Severity = severity.String
		if v.Severity == "" {
			v.Severity = string(vulnerability.SeverityInfo)
		}
		if cvss.Valid {
			v.CVSSScore = &cvss.Float64
		}
		if epss.Valid {
			v.EPSSScore = &epss.Float64
		}
		v.FixedVersions = component.SortVersions(fixedVersionLists(reported, catalog))
		v.AffectedVersions = component.SortVersions([]string(affected))
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return empty, fmt.Errorf("list package vulnerabilities: %w", err)
	}
	return pagination.NewResult(out, total, page), nil
}

// graphNodeSelect reads graph nodes for a set of link ids ($3).
func graphNodeSelect(ctx context.Context) string {
	return `
	SELECT s.id, p.id, sv.id, p.name, sv.raw, COALESCE(sv.purl, ''), p.purl_type, COALESCE(s.relationship, 'unknown'),
	       COALESCE(s.dep_scope, ''), s.location, s.depth,
	       count(f.id) FILTER (WHERE f.severity = 'critical'), count(f.id) FILTER (WHERE f.severity = 'high'),
	       count(f.id) FILTER (WHERE f.severity = 'medium'), count(f.id) FILTER (WHERE f.severity = 'low'),
	       COALESCE(bool_or(COALESCE(f.is_in_kev, false)), false)
	FROM asset_software s
	JOIN software_products p ON p.id = s.product_id
	JOIN software_versions sv ON sv.id = s.software_version_id
	LEFT JOIN findings f ON f.tenant_id = s.tenant_id AND f.asset_id = s.asset_id
	     AND f.component_id = s.software_version_id AND ` + packageVulnCond(ctx, "f", "s.tenant_id", nil) + `
	WHERE s.tenant_id = $1 AND s.asset_id = $2 AND s.id = ANY($3::uuid[])
	GROUP BY s.id, p.id, sv.id`
}

func (r *ComponentRepository) loadGraphNodes(ctx context.Context, tenantID, assetID shared.ID, ids []string) (map[string]component.GraphNode, error) {
	out := make(map[string]component.GraphNode, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, graphNodeSelect(ctx), tenantID.String(), assetID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("load graph nodes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var n component.GraphNode
		var depth sql.NullInt64
		var ptype string
		if err := scanNullAsZero(rows, &n.ID, &n.ProductID, &n.VersionID, &n.Name, &n.Version, &n.PURL, &ptype, &n.Relationship,
			&n.Scope, &n.Location, &depth, &n.Vulnerabilities.Critical, &n.Vulnerabilities.High,
			&n.Vulnerabilities.Medium, &n.Vulnerabilities.Low, &n.KEV); err != nil {
			return nil, fmt.Errorf("scan graph node: %w", err)
		}
		n.Ecosystem = software.EcosystemForType(ptype)
		if depth.Valid {
			d := int(depth.Int64)
			n.Depth = &d
		}
		out[n.ID] = n
	}
	return out, rows.Err()
}

// assetEdges loads the asset's whole edge list (bounded by the snapshot
// limits) as parent -> children and child -> parents maps.
func (r *ComponentRepository) assetEdges(ctx context.Context, tenantID, assetID shared.ID) (map[string][]string, map[string][]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT parent_id, child_id FROM asset_software_edges
		WHERE tenant_id = $1 AND asset_id = $2 LIMIT $3`, tenantID.String(), assetID.String(), software.MaxSnapshotEdges)
	if err != nil {
		return nil, nil, fmt.Errorf("load dependency edges: %w", err)
	}
	defer rows.Close()
	down, up := map[string][]string{}, map[string][]string{}
	for rows.Next() {
		var p, c string
		if err := rows.Scan(&p, &c); err != nil {
			return nil, nil, fmt.Errorf("scan dependency edge: %w", err)
		}
		down[p] = append(down[p], c)
		up[c] = append(up[c], p)
	}
	return down, up, rows.Err()
}

// DependencyPaths returns up to limit shortest paths from a root link to a
// link of the version on the asset.
func (r *ComponentRepository) DependencyPaths(ctx context.Context, tenantID, assetID, versionID shared.ID, limit int) ([]component.Path, error) {
	if limit <= 0 || limit > component.MaxPaths {
		limit = component.MaxPaths
	}
	targets, err := r.queryIDs(ctx, `SELECT id FROM asset_software
		WHERE tenant_id = $1 AND asset_id = $2 AND software_version_id = $3 AND source = 'package'`,
		tenantID.String(), assetID.String(), versionID.String())
	if err != nil {
		return nil, fmt.Errorf("dependency targets: %w", err)
	}
	if len(targets) == 0 {
		return nil, component.ErrComponentNotFound
	}
	_, up, err := r.assetEdges(ctx, tenantID, assetID)
	if err != nil {
		return nil, err
	}
	idPaths := component.ShortestPaths(targets, up, component.MaxGraphDepth, limit)
	// A link of the version with no parent (declared at another manifest) is
	// only a path of its own when nothing brings the version in.
	if longer := slicesWithParents(idPaths); len(longer) > 0 {
		idPaths = longer
	}
	need := map[string]bool{}
	for _, p := range idPaths {
		for _, id := range p {
			need[id] = true
		}
	}
	ids := make([]string, 0, len(need))
	for id := range need {
		ids = append(ids, id)
	}
	nodes, err := r.loadGraphNodes(ctx, tenantID, assetID, ids)
	if err != nil {
		return nil, err
	}
	out := make([]component.Path, 0, len(idPaths))
	for _, p := range idPaths {
		path := make(component.Path, 0, len(p))
		for _, id := range p {
			if n, ok := nodes[id]; ok {
				path = append(path, n)
			}
		}
		out = append(out, path)
	}
	return out, nil
}

func slicesWithParents(paths [][]string) [][]string {
	out := make([][]string, 0, len(paths))
	for _, p := range paths {
		if len(p) > 1 {
			out = append(out, p)
		}
	}
	return out
}

// DependencyGraph returns a bounded part of the asset's graph: around the
// focus version's links when given, else from the roots.
func (r *ComponentRepository) DependencyGraph(ctx context.Context, tenantID, assetID shared.ID, focus *shared.ID, depth, limit int) (*component.Graph, error) {
	if depth <= 0 || depth > component.MaxGraphDepth {
		depth = component.MaxGraphDepth
	}
	if limit <= 0 || limit > component.MaxGraphNodes {
		limit = component.MaxGraphNodes
	}
	args := []any{tenantID.String(), assetID.String()}
	q := `SELECT id FROM asset_software
		WHERE tenant_id = $1 AND asset_id = $2 AND source = 'package' AND superseded_at IS NULL`
	if focus != nil {
		q += ` AND software_version_id = $3`
		args = append(args, focus.String())
	}
	all, err := r.queryIDs(ctx, q+` LIMIT 100000`, args...)
	if err != nil {
		return nil, fmt.Errorf("dependency graph: %w", err)
	}
	roots, err := r.queryIDs(ctx, `SELECT id FROM asset_software
		WHERE tenant_id = $1 AND asset_id = $2 AND source = 'package' AND superseded_at IS NULL
		  AND (relationship = 'direct' OR depth = 0) LIMIT 100000`, tenantID.String(), assetID.String())
	if err != nil {
		return nil, fmt.Errorf("dependency graph: %w", err)
	}
	down, up, err := r.assetEdges(ctx, tenantID, assetID)
	if err != nil {
		return nil, err
	}
	var ids []string
	var edges []component.GraphEdge
	var truncated bool
	if focus != nil {
		if len(all) == 0 {
			return nil, component.ErrComponentNotFound
		}
		ids, edges, truncated = component.Neighborhood(all, down, up, depth, limit)
	} else {
		if len(roots) == 0 {
			for _, id := range all {
				if len(up[id]) == 0 {
					roots = append(roots, id)
				}
			}
		}
		ids, edges, truncated = component.Descend(roots, down, depth, limit)
	}
	nodes, err := r.loadGraphNodes(ctx, tenantID, assetID, ids)
	if err != nil {
		return nil, err
	}
	g := &component.Graph{Nodes: make([]component.GraphNode, 0, len(ids)), Edges: edges, Truncated: truncated}
	for _, id := range ids {
		if n, ok := nodes[id]; ok {
			g.Nodes = append(g.Nodes, n)
		}
	}
	if g.Edges == nil {
		g.Edges = []component.GraphEdge{}
	}
	return g, nil
}

// ListSBOMEntries returns the packages for an SBOM export: one asset's, or
// every in-scope asset's when assetID is nil; at most limit entries.
func (r *ComponentRepository) ListSBOMEntries(ctx context.Context, tenantID shared.ID, assetID *shared.ID,
	scope *shared.DataScope, limit int) ([]component.SBOMEntry, error) {
	return listSBOMEntries(ctx, r.db, tenantID, assetID, scope, limit)
}

func listSBOMEntries(ctx context.Context, q groupQuerier, tenantID shared.ID, assetID *shared.ID,
	scope *shared.DataScope, limit int) ([]component.SBOMEntry, error) {
	args := &sqlArgs{}
	tenant := args.add(tenantID.String())
	where := "WHERE s.tenant_id = " + tenant + " AND s.source = 'package' AND s.superseded_at IS NULL" + args.scopeOfLinks("s.asset_id", scope)
	var ofAsset string // the findings of the one asset only
	if assetID != nil {
		asset := args.add(assetID.String())
		where += " AND s.asset_id = " + asset
		ofAsset = " AND f.asset_id = " + asset
	}
	lim := args.add(limit)
	// The vulnerabilities are counted on the exported links only. Links are
	// grouped by version before the counts are joined, and the counts are
	// MATERIALIZED: else a plan made without statistics may count them again for
	// every link.
	rows, err := q.QueryContext(ctx, `
		WITH links AS (
			SELECT s.asset_id, s.product_id, s.software_version_id AS version_id, s.licenses
			FROM asset_software s
			`+linkAssetJoin+`
			`+where+`
		), packages AS (
			SELECT s.version_id, s.product_id,
			       COALESCE(array_agg(DISTINCT lic) FILTER (WHERE lic IS NOT NULL), '{}'::text[]) AS licenses
			FROM links s
			LEFT JOIN LATERAL unnest(s.licenses) AS lic ON true
			GROUP BY 1, 2
		), vulns AS MATERIALIZED (
			SELECT f.component_id AS version_id, count(DISTINCT `+packageVulnKeySQL+`) AS n
			FROM `+findingsOnLinksSQL(`SELECT `+packageFindingCols+` FROM findings f WHERE f.tenant_id = `+tenant+` AND f.component_id IS NOT NULL
				AND `+packageVulnCond(ctx, "f", tenant, scope)+ofAsset)+`
			LEFT JOIN vulnerabilities v ON v.id = f.vulnerability_id
			GROUP BY 1
		)
		SELECT sv.id, p.name, sv.raw, p.purl_type, COALESCE(sv.purl, ''), s.licenses, COALESCE(vulns.n, 0)
		FROM packages s
		JOIN software_products p ON p.id = s.product_id
		JOIN software_versions sv ON sv.id = s.version_id
		LEFT JOIN vulns ON vulns.version_id = s.version_id
		ORDER BY lower(COALESCE(sv.purl, p.name)), sv.raw
		LIMIT `+lim, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("list sbom entries: %w", err)
	}
	defer rows.Close()
	out := []component.SBOMEntry{}
	for rows.Next() {
		var e component.SBOMEntry
		var ptype string
		var lic pq.StringArray
		if err := scanNullAsZero(rows, &e.ID, &e.Name, &e.Version, &ptype, &e.PURL, &lic, &e.VulnerabilityCount); err != nil {
			return nil, fmt.Errorf("scan sbom entry: %w", err)
		}
		e.Ecosystem = software.EcosystemForType(ptype)
		e.Licenses = nonNilStrings([]string(lic))
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetVersion returns a version visible through an in-scope link or finding.
func (r *ComponentRepository) GetVersion(ctx context.Context, tenantID, versionID shared.ID, scope *shared.DataScope) (*component.FindingComponent, error) {
	args := &sqlArgs{}
	tenant := args.add(tenantID.String())
	version := args.add(versionID.String())
	linkScope := args.scope("s.asset_id", scope)
	findingScope := " AND " + findingViewerCond(ctx, "f", tenant, scope)
	if scope != nil {
		cond, _ := dataScopeCondAt("f.asset_id", scope, len(args.vals)-1)
		findingScope += " AND " + cond
	}
	var c component.FindingComponent
	var ptype string
	err := r.db.QueryRowContext(ctx, `
		SELECT sv.id, p.id, p.name, sv.raw, p.purl_type, COALESCE(sv.purl, '')
		FROM software_versions sv
		JOIN software_products p ON p.id = sv.product_id
		WHERE sv.id = `+version+` AND (sv.tenant_id IS NULL OR sv.tenant_id = `+tenant+`) AND p.purl_type IS NOT NULL
		  AND (EXISTS (SELECT 1 FROM asset_software s WHERE s.tenant_id = `+tenant+` AND s.software_version_id = sv.id`+linkScope+`)
		    OR EXISTS (SELECT 1 FROM findings f WHERE f.tenant_id = `+tenant+` AND f.component_id = sv.id`+findingScope+`))`,
		args.vals...).Scan(&c.VersionID, &c.ProductID, &c.Name, &c.Version, &ptype, &c.PURL)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, component.ErrComponentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get package version: %w", err)
	}
	c.Ecosystem = software.EcosystemForType(ptype)
	c.Licenses = []string{}
	return &c, nil
}

// GetFindingComponent returns the version a finding names, when it is global
// or the tenant's own, and how assetID uses it.
func (r *ComponentRepository) GetFindingComponent(ctx context.Context, tenantID, versionID shared.ID, assetID *shared.ID) (*component.FindingComponent, error) {
	var c component.FindingComponent
	var ptype string
	err := r.db.QueryRowContext(ctx, `
		SELECT sv.id, p.id, p.name, sv.raw, p.purl_type, COALESCE(sv.purl, '')
		FROM software_versions sv
		JOIN software_products p ON p.id = sv.product_id
		WHERE sv.id = $1 AND (sv.tenant_id IS NULL OR sv.tenant_id = $2) AND p.purl_type IS NOT NULL`,
		versionID.String(), tenantID.String()).Scan(&c.VersionID, &c.ProductID, &c.Name, &c.Version, &ptype, &c.PURL)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, component.ErrComponentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("finding component: %w", err)
	}
	c.Ecosystem = software.EcosystemForType(ptype)
	c.Licenses = []string{}
	if assetID == nil {
		return &c, nil
	}
	var depth sql.NullInt64
	var lic pq.StringArray
	err = r.db.QueryRowContext(ctx, `
		SELECT COALESCE(relationship, 'unknown'), COALESCE(dep_scope, ''), location, depth, licenses
		FROM asset_software
		WHERE tenant_id = $1 AND asset_id = $2 AND software_version_id = $3 AND source = 'package'
		ORDER BY COALESCE(depth, 99), location LIMIT 1`,
		tenantID.String(), assetID.String(), versionID.String()).Scan(&c.Relationship, &c.Scope, &c.Location, &depth, &lic)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("finding component usage: %w", err)
	}
	if depth.Valid {
		d := int(depth.Int64)
		c.Depth = &d
	}
	c.Licenses = nonNilStrings([]string(lic))
	return &c, nil
}
