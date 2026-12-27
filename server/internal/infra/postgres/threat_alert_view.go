package postgres

// What one viewer sees of an emerging-threat alert, as one SQL relation. The
// list, its tabs and tiles, the detail, the dashboard widget and the digests
// all read it, so their figures agree and none is computed from an asset
// outside the viewer's data scope.
//
// Threat model: an alert's stored level, score, title and product cover every
// asset of the organization. For a viewer with a data scope that hides some of
// the alert's assets they are computed again from the visible ones, with the
// rule of the planner (threatalert.Score and LevelFor; the parity test
// TestEmergingThreatUrgencyInScope_DB compares both), so they say nothing
// about the hidden ones.

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/advisory"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const (
	// openAlertSQL: the alert (a) still needs attention.
	openAlertSQL = `a.state IN ` + openAlertStates
	// hasAffectedHostSQL: a confirmed or likely host is in scope.
	hasAffectedHostSQL = `vc.c + vc.l > 0`
	// alertTierSQL is the alert's tier in the viewer's scope.
	alertTierSQL = `(CASE WHEN ` + hasAffectedHostSQL + ` THEN 'confirmed' ELSE 'possible' END)`
)

// alertViewSQL is the one rule that puts an alert in a tab.
func alertViewSQL(v threatalert.View) string {
	switch v {
	case threatalert.ViewAffected:
		return `(` + openAlertSQL + ` AND ` + hasAffectedHostSQL + `)`
	case threatalert.ViewUnsure:
		return `(` + openAlertSQL + ` AND NOT (` + hasAffectedHostSQL + `))`
	case threatalert.ViewClosed:
		return `(NOT (` + openAlertSQL + `))`
	}
	return sqlFalse
}

// alertReach says how a read finds its alerts, which decides how the hosts in
// scope are counted: the figures are the same, the cost is not.
type alertReach int

const (
	// oneAlert: the read names its alerts, so each one's assets are looked up.
	oneAlert alertReach = iota
	// everyAlert: the read covers the organization ($1), so its alert assets
	// are checked against the scope and grouped once.
	everyAlert
)

// viewerFactsSQL joins to the alert a what a viewer sees of it; its arguments
// are numbered from first.
//
// vc counts the alert's hosts in scope: c, l and p are the host rows of the
// confirmed, likely and possible tiers (a host that serves several ports is
// one; threatalert.HostCounts), i and k the hosts with an internet-facing or a
// critical asset, n the assets in scope, pr the product of the best match and
// pc how many distinct products match.
//
// vs is the level, the score with its exposure and confidence, and the
// searchable title. They are the stored ones when every asset of the alert is
// in scope.
func viewerFactsSQL(ctx context.Context, db *DB, tenantID shared.ID, scope *shared.DataScope, reach alertReach, first int) (string, []any, error) {
	cond, args := inScopeAsset(scope, first)
	if scope == nil {
		return viewerCountsSQL(cond, reach) + `
	CROSS JOIN LATERAL (SELECT false AS partial, a.level AS level, a.ets AS ets, 0 AS exposure, 0::float8 AS confidence, a.title AS title) vs`, args, nil
	}
	if reach == everyAlert {
		// The scope is resolved once over the assets, not once per row of the
		// alerts.
		inScope, scopeArgs := dataScopeCondAt("sa.id", scope, first)
		cond, args = `taa.asset_id = ANY (ARRAY(SELECT sa.id FROM assets sa WHERE sa.tenant_id = $1 AND `+inScope+`))`, scopeArgs
	}
	return scopedFactsSQL(ctx, db, tenantID, cond, args, reach, first)
}

// scopedFactsSQL is viewerFactsSQL for a scope predicate on taa.asset_id
// whose arguments are numbered from first.
func scopedFactsSQL(ctx context.Context, db *DB, tenantID shared.ID, cond string, args []any, reach alertReach, first int) (string, []any, error) {
	t, err := NewTenantRepository(db).GetByID(ctx, tenantID)
	if err != nil {
		return "", nil, fmt.Errorf("alert policy: %w", err)
	}
	all := t.TypedSettings()
	policy := all.EmergingThreats.Effective()
	var passing []string
	for _, s := range []string{pkgSevCritical, pkgSevHigh, pkgSevMedium, pkgSevLow, string(vulnerability.SeverityNone), ""} {
		if all.VulnMatching.SeverityPasses(s) {
			passing = append(passing, s)
		}
	}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(first+len(args)-1)
	}
	immediate, digest := arg(policy.ImmediateThreshold)+"::int", arg(policy.DigestThreshold)+"::int"
	possibleToo, severities := arg(policy.IncludePossibleInImmediate)+"::boolean", arg(pq.Array(passing))+"::text[]"
	public := arg(pq.Array(threatalert.PublicExploitBases())) + "::text[]"
	return viewerCountsSQL(cond, reach) + `
	CROSS JOIN LATERAL (
		SELECT vc.n < (SELECT count(*) FROM threat_alert_assets z WHERE z.tenant_id = a.tenant_id AND z.alert_id = a.id) AS partial,
			COALESCE((a.ets_breakdown->>'exploitation')::int, 0) AS exploitation,
			COALESCE((a.ets_breakdown->>'exploitation')::int, 0) + COALESCE((a.ets_breakdown->>'severity')::int, 0)
				+ COALESCE((a.ets_breakdown->>'freshness')::int, 0) AS points,
			CASE WHEN vc.c > 0 THEN 1.0 ELSE 0.8 END AS conf
	) vb
	CROSS JOIN LATERAL (
		SELECT LEAST(100, round((vb.points + vc.xc) * vb.conf))::int AS sure, LEAST(100, round((vb.points + vc.xp) * 0.5))::int AS maybe
	) vt
	CROSS JOIN LATERAL (
		SELECT ` + hasAffectedHostSQL + ` AND (vc.p = 0 OR vt.sure >= vt.maybe) AS sure
	) vw
	CROSS JOIN LATERAL (
		SELECT vb.partial,
			CASE WHEN vw.sure THEN vc.xc ELSE vc.xp END AS exposure,
			(CASE WHEN vw.sure THEN vb.conf ELSE 0.5 END)::float8 AS confidence,
			CASE WHEN NOT vb.partial THEN a.ets WHEN vw.sure THEN vt.sure ELSE vt.maybe END AS ets,
			CASE WHEN NOT vb.partial THEN a.level
				WHEN CASE WHEN vw.sure THEN vt.sure ELSE vt.maybe END >= ` + immediate + ` AND vb.exploitation >= 20
					AND (vw.sure OR ` + possibleToo + ` OR (a.in_kev AND vc.pi)) THEN 'immediate'
				WHEN NOT vw.sure AND a.severity = 'critical' AND vc.pk
					AND (a.in_kev OR COALESCE(a.ets_breakdown->>'exploitation_basis', '') = ANY(` + public + `))
					AND NOT EXISTS (SELECT 1 FROM advisory_cards ac WHERE ac.card_id = a.vuln_id AND ac.review_state = 'reported') THEN 'immediate'
				WHEN CASE WHEN vw.sure THEN vt.sure ELSE vt.maybe END >= ` + digest + ` OR a.severity = ANY(` + severities + `) THEN 'digest'
				ELSE 'listed' END AS level,
			CASE WHEN vb.partial AND a.vuln_id LIKE 'CVE-%' THEN concat_ws(' ', a.vuln_id, vc.pr) ELSE a.title END AS title
		OFFSET 0 -- computed once per alert: without it every use repeats the whole expression
	) vs`, args, nil
}

// viewerCountsSQL is the vc of viewerFactsSQL; cond is the scope predicate on
// taa.asset_id. xc and xp are the exposure points (threatalert.Score) of the
// confirmed or likely and of the possible assets, pi and pk whether a possible
// asset is internet-facing, and internet-facing and critical.
func viewerCountsSQL(cond string, reach alertReach) string {
	const (
		possible = `taa.match_kind = 'possible'`
		critical = `taa.criticality = 'critical'`
		points   = `CASE WHEN taa.internet_facing AND ` + critical + ` THEN 30 WHEN taa.internet_facing THEN 20 WHEN ` + critical + ` THEN 15 ELSE 0 END`
	)
	counts := `count(DISTINCT ` + alertHostKeySQL + `) FILTER (WHERE taa.match_kind = 'confirmed') AS c,
			count(DISTINCT ` + alertHostKeySQL + `) FILTER (WHERE taa.match_kind = 'likely') AS l,
			count(DISTINCT ` + alertHostKeySQL + `) FILTER (WHERE ` + possible + `) AS p,
			count(DISTINCT ` + alertHostKeySQL + `) FILTER (WHERE taa.internet_facing) AS i,
			count(DISTINCT ` + alertHostKeySQL + `) FILTER (WHERE ` + critical + `) AS k,
			count(*) AS n,
			COALESCE((array_agg(taa.product ORDER BY CASE taa.match_kind WHEN 'confirmed' THEN 0 WHEN 'likely' THEN 1 ELSE 2 END,
				taa.confidence DESC, taa.product) FILTER (WHERE taa.product <> ''))[1], '') AS pr,
			count(DISTINCT taa.product) FILTER (WHERE taa.product <> '') AS pc,
			COALESCE(max(` + points + `) FILTER (WHERE NOT ` + possible + `), 0) AS xc,
			COALESCE(max(` + points + `) FILTER (WHERE ` + possible + `), 0) AS xp,
			COALESCE(bool_or(taa.internet_facing) FILTER (WHERE ` + possible + `), false) AS pi,
			COALESCE(bool_or(taa.internet_facing AND ` + critical + `) FILTER (WHERE ` + possible + `), false) AS pk
		FROM threat_alert_assets taa`
	if reach == everyAlert {
		return `JOIN (
		SELECT taa.alert_id, ` + counts + `
		WHERE taa.tenant_id = $1 AND ` + cond + ` GROUP BY taa.alert_id
	) vc ON vc.alert_id = a.id`
	}
	return `LEFT JOIN LATERAL (
		SELECT ` + counts + `
		WHERE taa.tenant_id = a.tenant_id AND taa.alert_id = a.id AND ` + cond + `
	) vc ON true`
}

// viewerColumns is the select list viewerFacts reads.
const viewerColumns = `vc.c, vc.l, vc.p, vc.i, vc.k, vc.pr, vc.pc, vs.partial, vs.level, vs.ets, vs.exposure, vs.confidence`

// viewerFacts is one alert's facts in a viewer's scope.
type viewerFacts struct {
	c, l, p, i, k, pc int
	pr                string
	partial           bool
	level             string
	ets, exposure     int
	confidence        float64
}

func (v *viewerFacts) dest() []any {
	return []any{&v.c, &v.l, &v.p, &v.i, &v.k, &v.pr, &v.pc, &v.partial, &v.level, &v.ets, &v.exposure, &v.confidence}
}

// apply replaces the alert's organization-wide facts with the viewer's.
func (v *viewerFacts) apply(a *threatalert.Alert) {
	a.Confirmed, a.Likely, a.Possible, a.InternetFacing = v.c, v.l, v.p, v.i
	a.Critical, a.Product, a.ProductCount = v.k, v.pr, v.pc
	a.Tier = threatalert.TierPossible
	if v.c+v.l > 0 {
		a.Tier = threatalert.TierConfirmed
	}
	if !v.partial {
		return
	}
	a.Level, a.ETS = threatalert.Level(v.level), v.ets
	a.Breakdown.Exposure, a.Breakdown.Confidence, a.Breakdown.Total = v.exposure, v.confidence, v.ets
	if !advisory.IsCardID(a.VulnID) {
		a.Title = threatalert.Title(a.VulnID, v.pr)
	}
}

// beginAlertRead starts the read transaction of the relation. JIT compilation is
// off: the relation is one wide expression per alert, which takes seconds to
// compile and milliseconds to run.
func beginAlertRead(ctx context.Context, db *DB) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin alert read: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "SET LOCAL jit = off"); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("alert read settings: %w", err)
	}
	return tx, nil
}

// alertsInScope is the FROM clause of every alert list read: the tenant's
// alerts with at least one asset in the viewer's data scope ($1 is the
// tenant), with what the viewer sees of each as vc and vs.
func alertsInScope(ctx context.Context, db *DB, tenantID shared.ID, scope *shared.DataScope, reach alertReach) (string, []any, error) {
	facts, args, err := viewerFactsSQL(ctx, db, tenantID, scope, reach, 2)
	if err != nil {
		return "", nil, err
	}
	return ` FROM threat_alerts a ` + facts + ` WHERE a.tenant_id = $1 AND vc.n > 0`, append([]any{tenantID.String()}, args...), nil
}
