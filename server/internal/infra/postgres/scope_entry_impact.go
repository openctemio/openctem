package postgres

// The impact of a change to several scope entries, counted in SQL over the
// caller's data scope: the assets a set of entries brings into scope, or the
// assets only they keep in scope. The scope status is the asset list's own
// (asset_scope_status.go), so the preview and the list filter agree. Every
// subquery is pinned to the tenant.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/lib/pq"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// entryImpactScopeSlot marks where the data scope clause goes.
const entryImpactScopeSlot = "/*data-scope*/"

var _ scopeapp.EntryImpactCounter = (*ScopeCoverageRepository)(nil)

// EntryChangeImpact implements scopeapp.EntryImpactCounter. One statement, in
// a read-only transaction bounded like every interactive read: past the
// bound it answers ErrImpactNotCounted and the preview says it is unknown.
func (r *ScopeCoverageRepository) EntryChangeImpact(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, ids []string, direction string) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	if ds != nil && !ds.TenantID.IsZero() && ds.TenantID != tenantID {
		return 0, nil // a scope for another tenant admits nothing (fail closed)
	}
	q, err := entryImpactSQL(direction, chosenByID)
	if err != nil {
		return 0, err
	}
	return r.countImpact(ctx, q, ds, []any{tenantID.String(), pq.Array(ids)})
}

var _ scopeapp.PatternImpactCounter = (*ScopeCoverageRepository)(nil)

// PatternImpact implements scopeapp.PatternImpactCounter: the visible
// inventory assets a new permanent entry (targetType, pattern), once in
// effect, would bring into scope. It is the entering count of the bulk
// preview with the composed entry in place of chosen ids, so the add
// preview, the bulk preview and the asset list agree.
func (r *ScopeCoverageRepository) PatternImpact(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, targetType, pattern string) (int, error) {
	if ds != nil && !ds.TenantID.IsZero() && ds.TenantID != tenantID {
		return 0, nil // a scope for another tenant admits nothing (fail closed)
	}
	q, err := entryImpactSQL(scopeapp.ImpactEntering, chosenComposed)
	if err != nil {
		return 0, err
	}
	return r.countImpact(ctx, q, ds, []any{tenantID.String(), targetType, pattern})
}

// countImpact runs one impact statement over the data scope, bounded like
// every interactive read.
func (r *ScopeCoverageRepository) countImpact(ctx context.Context, q string, ds *shared.DataScope, args []any) (int, error) {
	sc, args := scopeClause("a.id", ds, args)
	var n int
	tx, err := beginRead(ctx, r.db.DB, interactiveReadTimeout)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	// The plan's cost estimate is high (a join over every asset's name
	// suffixes) while the work is short: compiling it costs seconds and
	// saves nothing.
	if _, err := tx.ExecContext(ctx, `SET LOCAL jit = off`); err != nil {
		return 0, fmt.Errorf("count entry change impact: %w", err)
	}
	//nolint:gosec // G202: the status, match and scope clauses are fixed SQL with numbered placeholders
	err = tx.QueryRowContext(ctx, strings.Replace(q, entryImpactScopeSlot, sc, 1), args...).Scan(&n)
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "57014" { // query_canceled: the bound passed
		return 0, scopeapp.ErrImpactNotCounted
	}
	if err != nil {
		return 0, fmt.Errorf("count entry change impact: %w", err)
	}
	return n, nil
}

// The chosen entries of an impact statement: existing entries by id ($2,
// an array of ids), or one composed entry that does not exist yet ($2 its
// kind, $3 its pattern; never in effect now).
const (
	chosenByID     = "id"
	chosenComposed = "composed"
)

// entryImpactSQL is the count statement of one direction ($1 tenant, then
// the chosen entries' parameters), with entryImpactScopeSlot where the data
// scope clause goes.
//
// It answers what the asset list's scope status (assetScopeStatusSQL) says
// before and after the change, without evaluating it per asset and entry:
// every entry is read once (assetlist.ScopeEntryNormSQL) and every asset's
// host once; a name entry meets the names it covers by equality on the
// name's dot suffixes (a hash join), an address entry the addresses by
// containment, any other entry by assetlist.ScopeNormMatchSQL. Then, per
// asset: a chosen entry covers it, the other entries in effect do (leaving)
// or none in effect does (entering), and it is neither excluded nor
// internal, the cases of the status in the same order.
func entryImpactSQL(direction, chosenBy string) (string, error) {
	var chosen, other string
	switch direction {
	case scopeapp.ImpactEntering:
		// Not covered today: a chosen entry not in effect now would cover
		// it, and no entry in effect does.
		chosen, other = "chosen AND NOT live", "live"
	case scopeapp.ImpactLeaving:
		// In scope today through a chosen entry in effect, and through no
		// other entry in effect.
		chosen, other = "chosen AND live", "NOT chosen AND live"
	default:
		return "", fmt.Errorf("unknown impact direction %q", direction)
	}
	const inEffect = `st.status = 'active' AND (st.expires_at IS NULL OR st.expires_at > now())`
	const nameKinds, addrKinds = `('domain', 'subdomain', 'email_domain')`, `('ip_address', 'cidr', 'ip_range')`
	var source string
	switch chosenBy {
	case chosenByID:
		source = `SELECT st.target_type, st.pattern, st.id = ANY($2::uuid[]) AS chosen, ` + inEffect + ` AS live
		  FROM scope_targets st
		  WHERE st.tenant_id = $1 AND st.ports = '' AND st.protocol = ''
		    AND (st.id = ANY($2::uuid[]) OR (` + inEffect + `))`
	case chosenComposed:
		source = `SELECT $2::text AS target_type, $3::text AS pattern, true AS chosen, false AS live
		  UNION ALL
		  SELECT st.target_type, st.pattern, false, true
		  FROM scope_targets st
		  WHERE st.tenant_id = $1 AND st.ports = '' AND st.protocol = '' AND ` + inEffect
	default:
		return "", fmt.Errorf("unknown impact choice %q", chosenBy)
	}
	match := assetlist.ScopeNormMatchSQL("e", "e.target_type", "i.host", "i.ip", "i.lname")
	// Excluded is assetlist.ScopeExcludedSQL with each exclusion's pattern
	// read once (exc) instead of once per asset: the same answer, compared
	// rather than parsed for every asset the change touches.
	excMatch := assetlist.ScopeNormMatchSQL("x", "x.target_type", "i.host", "i.ip", "i.lname")
	q := `
		WITH ent AS MATERIALIZED (
		  SELECT st.target_type, ` + assetlist.ScopeEntryNormSQL("st") + `, st.chosen, st.live
		  FROM (` + source + `) st),
		exc AS MATERIALIZED (
		  SELECT se.exclusion_type AS target_type, ` + assetlist.ScopeEntryNormSQL("se") + `
		  FROM scope_exclusions se
		  WHERE se.tenant_id = $1 AND se.status = 'active' AND se.approved_at IS NOT NULL
		    AND (se.expires_at IS NULL OR se.expires_at > now())
		    AND se.exclusion_type NOT IN ('finding_type', 'scanner', 'path')),
		inv AS MATERIALIZED (
		  SELECT a.id, lower(a.name) AS lname, hh.host,
		         CASE WHEN pg_input_is_valid(hh.host, 'inet') THEN hh.host::inet END AS ip
		  FROM assets a CROSS JOIN LATERAL (SELECT ` + assetHostSQL("a") + ` AS host) hh
		  WHERE a.tenant_id = $1 AND a.deleted_at IS NULL` + entryImpactScopeSlot + `),
		pairs AS (
		  SELECT i.id, e.chosen, e.live FROM inv i
		  CROSS JOIN LATERAL (SELECT array_to_string(x.p[k:], '.') AS suf
		                      FROM (SELECT string_to_array(i.host, '.') AS p) x, generate_subscripts(x.p, 1) k) s
		  JOIN ent e ON e.target_type IN ` + nameKinds + ` AND e.root = s.suf AND (e.wild OR s.suf = i.host)
		  UNION ALL
		  SELECT i.id, e.chosen, e.live FROM inv i
		  JOIN ent e ON e.target_type IN ` + addrKinds + ` AND i.ip IS NOT NULL AND ` + match + `
		  UNION ALL
		  SELECT i.id, e.chosen, e.live FROM inv i
		  JOIN ent e ON e.target_type NOT IN ` + nameKinds + ` AND e.target_type NOT IN ` + addrKinds + ` AND ` + match + `),
		hit AS (
		  SELECT id FROM pairs GROUP BY id
		  HAVING bool_or(` + chosen + `) AND NOT bool_or(` + other + `))
		SELECT count(*) FROM hit
		JOIN inv i ON i.id = hit.id
		JOIN assets a ON a.id = i.id AND a.tenant_id = $1
		WHERE NOT EXISTS (SELECT 1 FROM asset_attributions srj
		                  WHERE srj.asset_id = a.id AND srj.tenant_id = $1 AND srj.state = 'rejected')
		  AND NOT EXISTS (SELECT 1 FROM exc x WHERE ` + excMatch + `)
		  AND NOT ` + assetlist.ScopeInternalSQL("a", "i.host", "i.ip")
	return q, nil
}
