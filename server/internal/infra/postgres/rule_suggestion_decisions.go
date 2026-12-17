package postgres

// Reads behind suggestions for suppression rules, priority rules and scope
// exclusions: the decisions the organization already made (findings closed
// as false positive or accepted, assets a person marked as not ours) and the
// open findings a P0 priority rule would match, within the caller's data
// scope. Every query filters on tenant_id, is capped and runs under the
// rule suggestion deadline.
// Design: server/docs/architecture/rule-suggestions.md.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/rulesuggest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var _ rulesuggest.DecisionStore = (*RuleSuggestionRepository)(nil)

// DecidedRules returns the tool rules with at least minDecided visible
// findings closed with status and no fixed finding of the same rule, most
// decided first, with how many findings of the rule are still open. Pentest
// findings are left out: an exception matches scanner rules.
func (r *RuleSuggestionRepository) DecidedRules(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, status string, minDecided, limit int) ([]rulesuggest.DecidedRule, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	visible, vals := findingVisibleCond(ctx, "f", "$1", scope, []any{tenantID.String()})
	args := &sqlArgs{vals: vals}
	statusArg := args.add(status)
	minArg := args.add(minDecided)
	visibleX, valsX := findingVisibleCond(ctx, "x", "$1", scope, args.vals)
	args.vals = valsX
	// The decided groups first (the (tenant_id, status) index), then, for
	// those few groups only, the open and fixed findings of the same rule.
	q := `WITH decided AS MATERIALIZED (
		SELECT f.tool_name, f.rule_id, count(*) AS n FROM findings f
		WHERE f.tenant_id = $1 AND f.status = ` + statusArg + ` AND f.source <> 'pentest'
			AND f.rule_id IS NOT NULL AND f.rule_id <> '' AND ` + visible + `
		GROUP BY f.tool_name, f.rule_id HAVING count(*) >= ` + minArg + `
		ORDER BY count(*) DESC, f.tool_name, f.rule_id LIMIT ` + fmt.Sprint(clampLimit(limit)*2) + `)
		SELECT d.tool_name, d.rule_id, d.n, o.open FROM decided d
		CROSS JOIN LATERAL (
			SELECT count(*) FILTER (WHERE ` + vulnerability.OpenStatusSQL("x.status") + `) AS open,
				count(*) FILTER (WHERE ` + vulnerability.FixedStatusSQL("x.status") + `) AS fixed
			FROM findings x WHERE x.tenant_id = $1 AND x.tool_name = d.tool_name AND x.rule_id = d.rule_id
				AND x.source <> 'pentest' AND ` + visibleX + `) o
		WHERE o.fixed = 0
		ORDER BY d.n DESC, d.tool_name, d.rule_id` + fmt.Sprintf(` LIMIT %d`, clampLimit(limit))
	rows, err := r.db.QueryContext(ctx, q, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: decided rules: %w", err)
	}
	defer rows.Close()
	out := []rulesuggest.DecidedRule{}
	for rows.Next() {
		var d rulesuggest.DecidedRule
		if err := rows.Scan(&d.Tool, &d.RuleID, &d.Decided, &d.Open); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan decided rule: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// NotOursAssets returns the live assets, of the kinds an exclusion can name,
// whose attribution a person rejected (decided_by set) and that no pending
// or active exclusion with the same pattern names yet, newest decision
// first.
func (r *RuleSuggestionRepository) NotOursAssets(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]rulesuggest.NotOursAsset, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	args := &sqlArgs{}
	tenant := args.add(tenantID.String())
	q := `SELECT a.name, a.asset_type FROM asset_attributions t
		JOIN assets a ON a.id = t.asset_id AND a.tenant_id = t.tenant_id AND a.deleted_at IS NULL
		WHERE t.tenant_id = ` + tenant + ` AND t.state = 'rejected' AND t.decided_by IS NOT NULL
			AND a.asset_type IN ('domain', 'subdomain', 'ip_address', 'repository')
			AND NOT EXISTS (SELECT 1 FROM scope_exclusions e WHERE e.tenant_id = t.tenant_id
				AND e.status IN ('active', 'pending') AND lower(e.pattern) = lower(a.name))` +
		args.scope("a.id", scope) +
		fmt.Sprintf(` ORDER BY t.decided_at DESC NULLS LAST, a.name LIMIT %d`, clampLimit(limit))
	rows, err := r.db.QueryContext(ctx, q, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: not ours assets: %w", err)
	}
	defer rows.Close()
	out := []rulesuggest.NotOursAsset{}
	for rows.Next() {
		var a rulesuggest.NotOursAsset
		if err := rows.Scan(&a.Name, &a.AssetType); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan not ours asset: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// PriorityRules returns the class and conditions of every priority rule of
// the tenant, active or not (at most 200).
func (r *RuleSuggestionRepository) PriorityRules(ctx context.Context, tenantID shared.ID) ([]rulesuggest.PriorityRuleRow, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	rows, err := r.db.QueryContext(ctx, `SELECT priority_class, conditions FROM priority_override_rules
		WHERE tenant_id = $1 ORDER BY evaluation_order DESC, id LIMIT 200`, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: priority rules: %w", err)
	}
	defer rows.Close()
	out := []rulesuggest.PriorityRuleRow{}
	for rows.Next() {
		var (
			row rulesuggest.PriorityRuleRow
			raw []byte
		)
		if err := rows.Scan(&row.Class, &raw); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan priority rule: %w", err)
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &row.Conditions); err != nil {
				// A rule whose conditions do not read covers nothing.
				row.Conditions = nil
			}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// PriorityCounts counts the open visible findings each suggested P0 rule
// would match: known exploited on a crown jewel (the column, or critical
// criticality, which the engine treats as one), known exploited on a public
// asset, EPSS of 50% or more on a crown jewel.
func (r *RuleSuggestionRepository) PriorityCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (rulesuggest.PriorityCounts, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	visible, vals := findingVisibleCond(ctx, "f", "$1", scope, []any{tenantID.String()})
	crown := `(a.is_crown_jewel IS TRUE OR a.criticality = 'critical')`
	q := `SELECT
			count(*) FILTER (WHERE f.is_in_kev IS TRUE AND ` + crown + `),
			count(*) FILTER (WHERE f.is_in_kev IS TRUE AND a.exposure = 'public'),
			count(*) FILTER (WHERE f.epss_score >= 0.5 AND ` + crown + `)
		FROM findings f JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id
		WHERE f.tenant_id = $1 AND f.source <> 'pentest' AND ` + vulnerability.OpenStatusSQL("f.status") + `
			AND (f.is_in_kev IS TRUE OR f.epss_score >= 0.5) AND ` + visible
	var c rulesuggest.PriorityCounts
	if err := r.db.QueryRowContext(ctx, q, vals...).Scan(&c.KEVCrownJewel, &c.KEVPublic, &c.EPSSCrownJewel); err != nil {
		return c, fmt.Errorf("rule suggestions: priority counts: %w", err)
	}
	return c, nil
}
