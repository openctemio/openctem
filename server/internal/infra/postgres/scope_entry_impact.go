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
	q, err := entryImpactSQL(direction)
	if err != nil {
		return 0, err
	}
	args := []any{tenantID.String(), pq.Array(ids)}
	sc, args := scopeClause("a.id", ds, args)
	var n int
	tx, err := beginRead(ctx, r.db.DB, interactiveReadTimeout)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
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

// entryImpactSQL is the count statement of one direction ($1 tenant, $2 the
// chosen entry ids), with entryImpactScopeSlot where the data scope clause
// goes.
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
func entryImpactSQL(direction string) (string, error) {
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
	match := assetlist.ScopeNormMatchSQL("e", "e.target_type", "i.host", "i.ip", "i.lname")
	q := `
		WITH ent AS MATERIALIZED (
		  SELECT st.target_type, ` + assetlist.ScopeEntryNormSQL("st") + `,
		         st.id = ANY($2::uuid[]) AS chosen, ` + inEffect + ` AS live
		  FROM scope_targets st
		  WHERE st.tenant_id = $1 AND st.ports = '' AND st.protocol = ''
		    AND (st.id = ANY($2::uuid[]) OR (` + inEffect + `))),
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
		WHERE NOT ` + assetlist.ScopeExcludedSQL("a", "i.host", "i.ip", "i.lname") + `
		  AND NOT ` + assetlist.ScopeInternalSQL("a", "i.host", "i.ip")
	return q, nil
}
