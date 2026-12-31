package postgres

// Scope coverage: how much of the tenant's internet-facing inventory its
// active scope targets cover (research/53 SC8, S-3). Computed in one SQL
// statement, never by paging every asset into memory, and only over the
// assets the caller may see (Layer 2 data scope), so the counts are not an
// oracle for the size of the inventory outside the caller's scope.
//
// The match mirrors pkg/domain/scope on the asset's host (the name, or the
// host of a URL or host:port), as the active-probe authority does:
//
//   - domain targets: "x" is exactly x; "*.x" / "**.x" is x and every name
//     below it (RFC-054 §4.1);
//   - ip_address targets: the address; cidr / ip_range targets: the address
//     is inside the network or the a-b range;
//   - every other target type: the scope wildcard on the asset name
//     (exact, "prefix/*", or one "*").
//
// An active, approved, unexpired exclusion of the same kinds wins (an IP
// exclusion wins on any overlap). Exclusions of finding_type, scanner and
// path do not describe assets and are not applied here.

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/edgeaddr"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ScopeCoverageRepository counts scope coverage of the inventory.
type ScopeCoverageRepository struct {
	db           *DB
	matchTimeout time.Duration
}

// NewScopeCoverageRepository creates the repository.
func NewScopeCoverageRepository(db *DB) *ScopeCoverageRepository {
	return &ScopeCoverageRepository{db: db, matchTimeout: exclusionMatchTimeout}
}

// scopeCoverageAssetTypes are the stored internet-facing asset types (the EASM
// governed set without certificates, which are not probe targets).
var scopeCoverageAssetTypes = []string{"domain", "subdomain", "ip_address", "service", "application"}

// scopeCoverageInventoryStates are the attribution states inside the inventory
// (RFC-054 §4.4, §15: discovered included, so what no entry covers shows);
// an asset with no attribution record is in it too.
var scopeCoverageInventoryStates = []string{"confirmed", "discovered", "dependency", "monitor_only"}

const scopeCoverageQuery = `
WITH inv AS (
	SELECT a.id, lower(a.name) AS name,
		lower(rtrim(trim(both '[]' from CASE
			WHEN a.name ~ '://' THEN substring(a.name from '://(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)')
			WHEN a.name ~ '^[A-Za-z0-9.-]+#' THEN split_part(a.name, '#', 1)
			WHEN a.name ~ '^\[[^\]]+\]' THEN substring(a.name from '^(\[[^\]]+\])')
			-- A service, stored as host:port:proto (also host:port/proto and the
			-- unbracketed IPv6 v6:port:proto): the host (asset.SplitServiceName).
			WHEN a.name ~ ':[0-9]{1,5}[:/](tcp|udp|sctp)$' THEN regexp_replace(a.name, ':[0-9]{1,5}[:/](tcp|udp|sctp)$', '')
			WHEN a.name ~ '^[^:/]+:[0-9]+$' THEN split_part(a.name, ':', 1)
			ELSE a.name END), '.')) AS host
	FROM assets a
	WHERE a.tenant_id = $1
	  AND a.status = 'active'
	  AND a.asset_type = ANY($2)
	  AND (NOT EXISTS (SELECT 1 FROM asset_attributions x WHERE x.asset_id = a.id AND x.tenant_id = a.tenant_id)
	       OR EXISTS (SELECT 1 FROM asset_attributions x
	                  WHERE x.asset_id = a.id AND x.tenant_id = a.tenant_id AND x.state = ANY($3)))
	  AND ($4::uuid IS NULL OR a.id IN (
	       SELECT u.asset_id FROM user_accessible_assets u WHERE u.user_id = $4::uuid AND u.tenant_id = $1))
), c AS (
	SELECT i.id, i.name, i.host,
		CASE WHEN pg_input_is_valid(i.host, 'inet') THEN i.host::inet END AS ip
	FROM inv i
), cls AS (
	SELECT c.*,
		(c.ip IS NOT NULL AND (
			c.ip <<= ANY (ARRAY['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8','169.254.0.0/16',
			                    '100.64.0.0/10','0.0.0.0/8','::1/128','fc00::/7','fe80::/10']::inet[])))
		OR c.host = 'localhost' OR c.host LIKE '%.localhost' OR c.host LIKE '%.local'
		OR c.host LIKE '%.internal' OR c.host LIKE '%.lan' AS internal
	FROM c
), rules AS (
	SELECT r.side, r.kind, r.p,
		(r.p LIKE '*.%' OR r.p LIKE '**.%') AS wild,
		regexp_replace(r.p, '^\*\*?\.', '') AS root,
		CASE WHEN r.kind IN ('ip_address', 'cidr', 'ip_range') AND pg_input_is_valid(r.p, 'inet') THEN r.p::inet END AS net,
		CASE WHEN r.p ~ '^[^-]+-[^-]+$' AND pg_input_is_valid(trim(split_part(r.p, '-', 1)), 'inet')
		          AND pg_input_is_valid(trim(split_part(r.p, '-', 2)), 'inet')
		     THEN trim(split_part(r.p, '-', 1))::inet END AS lo,
		CASE WHEN r.p ~ '^[^-]+-[^-]+$' AND pg_input_is_valid(trim(split_part(r.p, '-', 1)), 'inet')
		          AND pg_input_is_valid(trim(split_part(r.p, '-', 2)), 'inet')
		     THEN trim(split_part(r.p, '-', 2))::inet END AS hi
	FROM (
		SELECT 'in' AS side, t.target_type AS kind, lower(rtrim(trim(t.pattern), '.')) AS p
		FROM scope_targets t WHERE t.tenant_id = $1 AND t.status = 'active' AND t.ports = '' AND t.protocol = ''
		UNION ALL
		SELECT 'out', e.exclusion_type, lower(rtrim(trim(e.pattern), '.'))
		FROM scope_exclusions e
		WHERE e.tenant_id = $1 AND e.status = 'active' AND e.approved_at IS NOT NULL
		  AND (e.expires_at IS NULL OR e.expires_at > now())
		  AND e.exclusion_type NOT IN ('finding_type', 'scanner', 'path')
	) r
), matched AS (
	SELECT cls.id,
		bool_or(m.side = 'in') AS covered,
		bool_or(m.side = 'out') AS excluded
	FROM cls
	JOIN rules m ON (
		(m.kind IN ('domain', 'subdomain', 'email_domain')
			AND ((NOT m.wild AND cls.host = m.root)
			  OR (m.wild AND (cls.host = m.root OR right(cls.host, length(m.root) + 1) = '.' || m.root))))
		OR (m.kind IN ('ip_address', 'cidr', 'ip_range') AND cls.ip IS NOT NULL AND (
			(m.net IS NOT NULL AND (cls.ip <<= m.net OR (m.side = 'out' AND cls.ip && m.net)))
			OR (m.lo IS NOT NULL AND m.hi IS NOT NULL AND cls.ip >= m.lo AND cls.ip <= m.hi)))
		OR (m.kind NOT IN ('domain', 'subdomain', 'email_domain', 'ip_address', 'cidr', 'ip_range') AND (
			cls.name = m.p
			OR (m.p LIKE '%/*' AND (cls.name = left(m.p, -2) OR left(cls.name, length(m.p) - 1) = left(m.p, -1)))
			OR (m.p NOT LIKE '%/*' AND array_length(string_to_array(m.p, '*'), 1) = 2
			    AND left(cls.name, length(split_part(m.p, '*', 1))) = split_part(m.p, '*', 1)
			    AND right(cls.name, length(split_part(m.p, '*', 2))) = split_part(m.p, '*', 2))))
	)
	GROUP BY cls.id
)
SELECT
	count(*) FILTER (WHERE NOT cls.internal) AS internet_facing,
	count(*) FILTER (WHERE NOT cls.internal AND coalesce(m.covered, false) AND NOT coalesce(m.excluded, false)) AS in_scope,
	count(*) FILTER (WHERE NOT cls.internal AND coalesce(m.excluded, false)) AS excluded,
	count(*) FILTER (WHERE cls.internal) AS internal
FROM cls LEFT JOIN matched m ON m.id = cls.id`

// CountCoverage counts the tenant's internet-facing inventory, the part of
// it the active scope targets cover (and no exclusion removes), and the
// internal names and addresses left out of both (zone-gated). A non-nil
// scope narrows every count to the assets that user may see.
func (r *ScopeCoverageRepository) CountCoverage(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (scopedom.InventoryCoverage, error) {
	var out scopedom.InventoryCoverage
	var user any
	if scope != nil {
		if !scope.TenantID.IsZero() && scope.TenantID != tenantID {
			// A scope for another tenant admits nothing (fail closed).
			return out, nil
		}
		if scope.Restricted() {
			// Program-only assets are not the organization's coverage; an
			// unrestricted scope counts like the whole organization.
			user = scope.UserID.String()
		}
	}
	err := r.db.QueryRowContext(ctx, scopeCoverageQuery, tenantID.String(),
		pq.Array(scopeCoverageAssetTypes), pq.Array(scopeCoverageInventoryStates), user).
		Scan(&out.InternetFacing, &out.InScope, &out.Excluded, &out.Internal)
	if err != nil {
		return out, fmt.Errorf("count scope coverage: %w", err)
	}
	return out, nil
}

// CountVisibleAssets counts the given assets of the tenant that the data
// scope lets the caller see (nil scope: every one); the scope join counts
// (scope.Service.JoinNow, PreviewJoin). Ids that are not the tenant's assets
// count for nothing.
func (r *ScopeCoverageRepository) CountVisibleAssets(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, assetIDs []string) (int, error) {
	ids := make([]string, 0, len(assetIDs))
	for _, id := range assetIDs {
		if _, err := shared.IDFromString(id); err == nil {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	if scope != nil && !scope.TenantID.IsZero() && scope.TenantID != tenantID {
		return 0, nil // a scope for another tenant admits nothing
	}
	// Every scope applies, also an unrestricted one: it still leaves out the
	// assets of a private program the caller is not a member of.
	scopeCond, args := dataScopeCond("a.id", scope, []any{tenantID.String(), pq.Array(ids)})
	var n int
	//nolint:gosec // G202: scopeCond is built from fixed SQL and numbered placeholders
	err := r.db.QueryRowContext(ctx, `
		SELECT count(*) FROM assets a
		WHERE a.tenant_id = $1 AND a.id = ANY($2::uuid[]) AND `+scopeCond, args...).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count visible assets: %w", err)
	}
	return n, nil
}

var _ scopeapp.ExclusionMatchCounter = (*ScopeCoverageRepository)(nil)

// maxExclusionSample is how many names a preview lists per pattern.
const maxExclusionSample = 10

// ExclusionMatches counts, for each candidate exclusion, the tenant's live
// inventory assets it would match (the same match as the scope status filter
// and the coverage count), narrowed to the data scope ds (nil: the whole
// tenant), with up to ten names. Results are in item order. One statement,
// and one each for resolvingNames and otherNameMatches.
func (r *ScopeCoverageRepository) ExclusionMatches(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []scopeapp.BulkExclusionItem) ([]scopeapp.ExclusionMatch, error) {
	return r.exclusionMatches(ctx, tenantID, ds, items, true, scopeapp.MatchParts{OtherNames: true, ResolvingNames: true, SiteTargets: true})
}

// ExclusionMatchCounts is ExclusionMatches without the findings of the assets
// and the targets of a whole site (all 0), and with the parts asked for: what
// decides who may change an entry.
func (r *ScopeCoverageRepository) ExclusionMatchCounts(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []scopeapp.BulkExclusionItem, parts scopeapp.MatchParts) ([]scopeapp.ExclusionMatch, error) {
	return r.exclusionMatches(ctx, tenantID, ds, items, false, parts)
}

// ExclusionAssetCounts counts the assets each exclusion matches, with their
// open findings and those closed as out of scope: the figures of the
// out-of-scope list.
func (r *ScopeCoverageRepository) ExclusionAssetCounts(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []scopeapp.BulkExclusionItem) ([]scopeapp.ExclusionMatch, error) {
	return r.exclusionMatches(ctx, tenantID, ds, items, true, scopeapp.MatchParts{})
}

func (r *ScopeCoverageRepository) exclusionMatches(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []scopeapp.BulkExclusionItem, preview bool, parts scopeapp.MatchParts) ([]scopeapp.ExclusionMatch, error) {
	out, err := r.matchAll(ctx, tenantID, ds, items, preview, parts)
	return out, readTimeoutAfter(ctx, readScopeMatches, r.matchTimeout, scopeapp.ErrExclusionMatchTimeout, err)
}

func (r *ScopeCoverageRepository) matchAll(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []scopeapp.BulkExclusionItem, preview bool, parts scopeapp.MatchParts) ([]scopeapp.ExclusionMatch, error) {
	out := make([]scopeapp.ExclusionMatch, len(items))
	if len(items) == 0 {
		return out, nil
	}
	if ds != nil && !ds.TenantID.IsZero() && ds.TenantID != tenantID {
		return out, nil // a scope for another tenant admits nothing (fail closed)
	}
	kinds := make([]string, len(items))
	patterns := make([]string, len(items))
	for i, it := range items {
		kinds[i], patterns[i] = it.ExclusionType, it.Pattern
	}
	if err := r.countMatches(ctx, tenantID, ds, kinds, patterns, preview, out); err != nil {
		return nil, err
	}
	if parts.ResolvingNames {
		if err := r.resolvingNames(ctx, tenantID, ds, kinds, patterns, out); err != nil {
			return nil, err
		}
	}
	if parts.OtherNames {
		if err := r.otherNameMatches(ctx, tenantID, ds, kinds, patterns, out); err != nil {
			return nil, err
		}
	}
	if parts.SiteTargets {
		if err := r.siteHostMatches(ctx, tenantID, ds, kinds, patterns, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// exclusionMatchTimeout bounds counting what patterns match: it reads the
// names of the whole inventory.
const exclusionMatchTimeout = 15 * time.Second

// exclusionMatchSQL is, for each pattern ($2 kinds, $3 patterns), the live
// assets of the tenant ($1) it matches: columns ord, id, name. The same
// answer as scopePatternMatchSQL on every pair, but each pattern and each
// host is read once, and a host meets the patterns by equality: whole, or its
// last labels, as many as a wildcard has (depths).
func exclusionMatchSQL(scopeCond string) string {
	return `
		items AS MATERIALIZED (
			SELECT i.ord, i.kind, ` + assetlist.ScopeEntryNormSQL("i") + `
			FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS i(kind, pattern, ord)),
		names AS MATERIALIZED (SELECT * FROM items WHERE kind IN ('domain', 'subdomain', 'email_domain')),
		depths AS MATERIALIZED (SELECT DISTINCT cardinality(string_to_array(root, '.')) AS d FROM names WHERE wild),
		addrs AS MATERIALIZED (SELECT * FROM items WHERE kind IN ('ip_address', 'cidr', 'ip_range')),
		others AS MATERIALIZED (SELECT * FROM items
			WHERE kind NOT IN ('domain', 'subdomain', 'email_domain', 'ip_address', 'cidr', 'ip_range')),
		inv AS MATERIALIZED (
			SELECT h.id, h.name, h.host, CASE WHEN pg_input_is_valid(h.host, 'inet') THEN h.host::inet END AS ip
			FROM (SELECT a.id, a.name, ` + assetHostSQL("a") + ` AS host FROM assets a
			      WHERE a.tenant_id = $1 AND a.deleted_at IS NULL` + scopeCond + ` OFFSET 0) h),
		hit AS MATERIALIZED (
			SELECT n.ord, inv.id, inv.name FROM inv JOIN names n ON NOT n.wild AND n.root = inv.host
			UNION ALL
			SELECT n.ord, p.id, p.name
			FROM (SELECT l.id, l.name, array_to_string(l.parts[cardinality(l.parts) - d + 1:], '.') AS suffix
			      FROM (SELECT inv.id, inv.name, string_to_array(inv.host, '.') AS parts FROM inv OFFSET 0) l
			      JOIN depths ON d <= cardinality(l.parts)) p
			JOIN names n ON n.wild AND n.root = p.suffix
			UNION ALL
			SELECT x.ord, inv.id, inv.name FROM inv
			JOIN addrs x ON inv.ip <<= x.net OR (inv.ip >= x.lo AND inv.ip <= x.lo_hi)
			WHERE inv.ip IS NOT NULL
			UNION ALL
			SELECT o.ord, inv.id, inv.name FROM inv
			JOIN others o ON ` + assetlist.ScopeNormMatchSQL("o", "o.kind", "inv.host", "inv.ip", "lower(inv.name)") + `)`
}

// countMatches fills the matched assets of each pattern, a sample of their
// names and, with findings, how many findings those assets have.
func (r *ScopeCoverageRepository) countMatches(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, kinds, patterns []string, findings bool, out []scopeapp.ExclusionMatch) error {
	args := []any{tenantID.String(), pq.Array(kinds), pq.Array(patterns)}
	sc, args := scopeClause("a.id", ds, args)
	tx, err := beginRead(ctx, r.db.DB, r.matchTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Compiling this statement costs more than running it (as for
	// SyncAssetFlags).
	if _, err := tx.ExecContext(ctx, `SET LOCAL jit = off`); err != nil {
		return err
	}
	counts := `SELECT NULL::uuid AS asset_id, 0 AS open, 0 AS critical, 0 AS kept_open, 0 AS closed WHERE false`
	if findings {
		open := `f.status IN ` + scopeEffectsOpenStatuses
		counts = `SELECT f.asset_id, count(*) FILTER (WHERE ` + open + `) AS open,
				count(*) FILTER (WHERE ` + open + ` AND (f.severity = 'critical' OR f.priority_class = 'P0' OR COALESCE(f.is_in_kev, false))) AS critical,
				count(*) FILTER (WHERE ` + open + ` AND ` + keptOpenSQL("f") + `) AS kept_open,
				count(*) FILTER (WHERE f.status = 'resolved' AND f.closure_reason = 'out_of_scope') AS closed
			FROM findings f WHERE f.tenant_id = $1 AND f.asset_id IN (SELECT id FROM hit)
			  AND (` + open + ` OR f.status = 'resolved')
			GROUP BY f.asset_id`
	}
	//nolint:gosec // G202: the match, count and scope clauses are fixed SQL with numbered placeholders
	rows, err := tx.QueryContext(ctx, `
		WITH `+exclusionMatchSQL(sc)+`,
		fc AS MATERIALIZED (`+counts+`)
		SELECT hit.ord, count(*), COALESCE(sum(fc.open), 0), COALESCE(sum(fc.critical), 0), COALESCE(sum(fc.kept_open), 0), COALESCE(sum(fc.closed), 0),
			(array_agg(hit.name ORDER BY hit.name))[1:`+fmt.Sprint(maxExclusionSample)+`]
		FROM hit LEFT JOIN fc ON fc.asset_id = hit.id
		GROUP BY hit.ord`, args...)
	if err != nil {
		return fmt.Errorf("count what exclusions match: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ord int
		var m scopeapp.ExclusionMatch
		if err := rows.Scan(&ord, &m.Matched, &m.OpenFindings, &m.CriticalFindings, &m.KeptOpenFindings, &m.ClosedFindings, pq.Array(&m.Sample)); err != nil {
			return err
		}
		if ord >= 1 && ord <= len(out) {
			out[ord-1] = m
		}
	}
	return rows.Err()
}

// siteHostMatches fills, for each URL that covers a whole site, the assets on
// its host that the URL does not match itself, within the data scope. Nothing
// runs without such an item.
func (r *ScopeCoverageRepository) siteHostMatches(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, kinds, patterns []string, out []scopeapp.ExclusionMatch) error {
	var types, hosts, urls []string
	var at []int64
	for i, k := range kinds {
		if k != string(scopedom.ExclusionTypeURL) {
			continue
		}
		if typ, host, ok := scopedom.WholeSiteHost(patterns[i]); ok {
			out[i].WholeSite = true
			types, hosts, urls, at = append(types, string(typ)), append(hosts, host), append(urls, patterns[i]), append(at, int64(i+1))
		}
	}
	if len(at) == 0 {
		return nil
	}
	args := []any{tenantID.String(), pq.Array(types), pq.Array(hosts), pq.Array(urls), pq.Array(at)}
	sc, args := scopeClause("a.id", ds, args)
	//nolint:gosec // G202: the match and scope clauses are fixed SQL with numbered placeholders
	rows, err := r.db.QueryContext(ctx, `
		WITH items AS (
			SELECT * FROM unnest($2::text[], $3::text[], $4::text[], $5::bigint[]) AS i(kind, host, url, ord)
		), inv AS (
			SELECT a.name, lower(a.name) AS lname, hh.host,
				CASE WHEN pg_input_is_valid(hh.host, 'inet') THEN hh.host::inet END AS ip
			FROM assets a CROSS JOIN LATERAL (SELECT `+assetHostSQL("a")+` AS host) hh
			WHERE a.tenant_id = $1 AND a.deleted_at IS NULL`+sc+`
		)
		SELECT items.ord, count(*), COALESCE((array_agg(inv.name ORDER BY inv.name))[1:`+fmt.Sprint(maxExclusionSample)+`], '{}')
		FROM items JOIN inv ON `+scopePatternMatchSQL("items.kind", "items.host", "inv.host", "inv.ip", "inv.lname")+`
		WHERE NOT COALESCE(`+scopePatternMatchSQL("'url'", "items.url", "inv.host", "inv.ip", "inv.lname")+`, false)
		GROUP BY items.ord`, args...)
	if err != nil {
		return fmt.Errorf("preview assets on the host of an excluded site: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ord, n int
		var sample []string
		if err := rows.Scan(&ord, &n, pq.Array(&sample)); err != nil {
			return err
		}
		if ord >= 1 && ord <= len(out) {
			out[ord-1].SiteTargets, out[ord-1].SiteTargetSample = n, sample
		}
	}
	return rows.Err()
}

// otherNameMatches fills, for each exclusion of a name or a repository, the
// assets it leaves out only because they have the name besides their present
// one (otherNamesSQL), within the data scope. One statement over the renamed,
// merged and recorded names; nothing runs without such an item.
func (r *ScopeCoverageRepository) otherNameMatches(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, kinds, patterns []string, out []scopeapp.ExclusionMatch) error {
	if !slices.ContainsFunc(kinds, func(k string) bool {
		return k == string(scopedom.ExclusionTypeDomain) || k == string(scopedom.ExclusionTypeSubdomain) || k == string(scopedom.ExclusionTypeRepository)
	}) {
		return nil
	}
	args := []any{tenantID.String(), pq.Array(kinds), pq.Array(patterns)}
	sc, args := scopeClause("a.id", ds, args)
	//nolint:gosec // G202: the name, match and scope clauses are fixed SQL with numbered placeholders
	rows, err := r.db.QueryContext(ctx, `
		WITH items AS (
			SELECT i.kind, i.pattern, i.ord FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS i(kind, pattern, ord)
			WHERE i.kind IN ('domain', 'subdomain', 'repository')
		), other AS MATERIALIZED (`+otherNamesSQL+`
		), hit AS (
			SELECT DISTINCT items.ord, items.kind, items.pattern, o.asset_id
			FROM items JOIN other o ON `+scopePatternMatchSQL("items.kind", "items.pattern", "o.n", "NULL::inet", "o.raw")+`
		)
		SELECT hit.ord, count(*), COALESCE((array_agg(a.name ORDER BY a.name))[1:`+fmt.Sprint(maxExclusionSample)+`], '{}')
		FROM hit JOIN assets a ON a.tenant_id = $1 AND a.id = hit.asset_id AND a.deleted_at IS NULL
		WHERE NOT COALESCE(`+scopePatternMatchSQL("hit.kind", "hit.pattern", assetHostSQL("a"), "NULL::inet", "lower(a.name)")+`, false)`+sc+`
		GROUP BY hit.ord`, args...)
	if err != nil {
		return fmt.Errorf("preview assets with an excluded other name: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ord, n int
		var sample []string
		if err := rows.Scan(&ord, &n, pq.Array(&sample)); err != nil {
			return err
		}
		if ord >= 1 && ord <= len(out) {
			out[ord-1].OtherNames, out[ord-1].OtherNameSample = n, sample
		}
	}
	return rows.Err()
}

// addressExclusionKinds are the exclusion kinds that reach the names
// resolving into them.
var addressExclusionKinds = map[string]bool{
	string(scopedom.ExclusionTypeIPAddress): true, string(scopedom.ExclusionTypeIPRange): true,
	string(scopedom.ExclusionTypeCIDR): true,
}

// resolvingNames fills, for each address, range or CIDR item, the names
// (assets whose host is not an address) that resolve to an address inside
// it, within the data scope: the exclusion matches them too
// (scope.AssetExclusionValues). Addresses inside a published shared front
// end range (edgeaddr.SharedFrontEnd: a shared prefix holds it and no
// dedicated one does) never count (scope.PropagatingAddresses). One
// statement; nothing runs without an address item.
func (r *ScopeCoverageRepository) resolvingNames(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, kinds, patterns []string, out []scopeapp.ExclusionMatch) error {
	hasAddress := false
	for _, k := range kinds {
		if addressExclusionKinds[k] {
			hasAddress = true
			break
		}
	}
	if !hasAddress {
		return nil
	}
	c := edgeaddr.Default()
	sharedPfx := prefixStrings(c.SharedFrontEndPrefixes())
	dedicatedPfx := prefixStrings(c.DedicatedPrefixes())
	args := []any{tenantID.String(), pq.Array(kinds), pq.Array(patterns), pq.Array(asset.AddressPropertyKeys())}
	sc, args := scopeClause("a.id", ds, args)
	sharedAt, dedicatedAt := len(args)+1, len(args)+2
	args = append(args, pq.Array(sharedPfx), pq.Array(dedicatedPfx))
	//nolint:gosec // G202: the match, address and scope clauses are fixed SQL with numbered placeholders
	rows, err := r.db.QueryContext(ctx, `
		WITH items AS (
			SELECT i.kind, i.pattern, i.ord FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS i(kind, pattern, ord)
			WHERE i.kind IN ('ip_address', 'ip_range', 'cidr')
		), inv AS (
			SELECT a.id, a.name, a.properties
			FROM assets a CROSS JOIN LATERAL (SELECT `+assetHostSQL("a")+` AS host) hh
			WHERE a.tenant_id = $1 AND a.deleted_at IS NULL AND a.properties ?| $4::text[]
			  AND NOT pg_input_is_valid(hh.host, 'inet')`+sc+`
		)
		SELECT items.ord, count(inv.id), COALESCE((array_agg(inv.name ORDER BY inv.name))[1:`+fmt.Sprint(maxExclusionSample)+`], '{}')
		FROM items JOIN inv ON EXISTS (
			SELECT 1 FROM (`+resolvedAddressesSQL("inv")+`) ra
			WHERE NOT (ra.addr <<= ANY($`+fmt.Sprint(sharedAt)+`::inet[]) AND NOT ra.addr <<= ANY($`+fmt.Sprint(dedicatedAt)+`::inet[]))
			  AND `+scopePatternMatchSQL("items.kind", "items.pattern", "''", "ra.addr", "''")+`)
		GROUP BY items.ord`, args...)
	if err != nil {
		return fmt.Errorf("preview names resolving into exclusions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ord, n int
		var sample []string
		if err := rows.Scan(&ord, &n, pq.Array(&sample)); err != nil {
			return err
		}
		if ord >= 1 && ord <= len(out) {
			out[ord-1].Names, out[ord-1].NameSample = n, sample
		}
	}
	return rows.Err()
}

// resolvedAddressesSQL selects (column addr, inet) the addresses an alias
// with a properties column records under ip_addresses and every synonym of
// it, read as asset.IPAddresses reads them: a string holding one address or
// a list split on commas, spaces or semicolons, an object holding
// "address", or an array of those. The keys come from the generated
// registry, never from input.
func resolvedAddressesSQL(a string) string {
	keys := asset.AddressPropertyKeys()
	vals := make([]string, len(keys))
	for i, k := range keys {
		vals[i] = fmt.Sprintf("%s.properties->'%s'", a, k)
	}
	return `SELECT trim(s.part)::inet AS addr
		FROM unnest(ARRAY[` + strings.Join(vals, ", ") + `]::jsonb[]) v(val)
		CROSS JOIN LATERAL jsonb_array_elements(CASE jsonb_typeof(v.val) WHEN 'array' THEN v.val ELSE jsonb_build_array(v.val) END) e(el)
		CROSS JOIN LATERAL regexp_split_to_table(CASE jsonb_typeof(e.el) WHEN 'string' THEN e.el #>> '{}' WHEN 'object' THEN e.el->>'address' END, '[,; ]+') s(part)
		WHERE v.val IS NOT NULL AND trim(s.part) !~ '/' AND pg_input_is_valid(trim(s.part), 'inet')`
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}
