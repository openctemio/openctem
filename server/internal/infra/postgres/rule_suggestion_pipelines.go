package postgres

// Counts behind CI gate policy and ticket routing suggestions: repositories
// with open critical or high findings, and open findings per asset scope or
// criticality, within the caller's data scope. Every query filters on
// tenant_id, is capped and runs under the rule suggestion deadline.
// Design: server/docs/architecture/rule-suggestions.md.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/rulesuggest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var _ rulesuggest.PipelineStore = (*RuleSuggestionRepository)(nil)

// RepositoryOpenCounts returns the tenant's live repositories with open
// critical or high visible findings, most first.
func (r *RuleSuggestionRepository) RepositoryOpenCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]rulesuggest.NamedCount, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	visible, vals := findingVisibleCond(ctx, "f", "$1", scope, []any{tenantID.String()})
	q := `SELECT a.id, a.name, count(*) FROM findings f
		JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.deleted_at IS NULL AND a.asset_type = 'repository'
		WHERE f.tenant_id = $1 AND f.source <> 'pentest' AND f.severity IN ('critical', 'high') AND ` +
		vulnerability.OpenStatusSQL("f.status") + ` AND ` + visible +
		fmt.Sprintf(` GROUP BY a.id, a.name ORDER BY count(*) DESC, a.name LIMIT %d`, clampLimit(limit))
	return r.namedCounts(ctx, "repositories", q, vals)
}

func (r *RuleSuggestionRepository) namedCounts(ctx context.Context, what, q string, vals []any) ([]rulesuggest.NamedCount, error) {
	rows, err := r.db.QueryContext(ctx, q, vals...)
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: %s: %w", what, err)
	}
	defer rows.Close()
	out := []rulesuggest.NamedCount{}
	for rows.Next() {
		var c rulesuggest.NamedCount
		if err := rows.Scan(&c.ID, &c.Name, &c.N); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan %s: %w", what, err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// assetAttributes are the asset columns OpenFindingsByAsset groups by: a
// fixed list, never input.
var assetAttributes = map[string]string{rulesuggest.AttrScope: "a.scope", rulesuggest.AttrCriticality: "a.criticality"}

// OpenFindingsByAsset counts the tenant's open visible findings per value of
// an asset attribute (scope or criticality), most first.
func (r *RuleSuggestionRepository) OpenFindingsByAsset(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, attribute string, limit int) ([]rulesuggest.Count, error) {
	col, ok := assetAttributes[attribute]
	if !ok {
		return nil, fmt.Errorf("%w: unknown asset attribute", shared.ErrValidation)
	}
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	visible, vals := findingVisibleCond(ctx, "f", "$1", scope, []any{tenantID.String()})
	q := `SELECT ` + col + `, count(*) FROM findings f
		JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.deleted_at IS NULL
		WHERE f.tenant_id = $1 AND f.source <> 'pentest' AND ` + vulnerability.OpenStatusSQL("f.status") + ` AND ` + visible +
		` AND ` + col + ` IS NOT NULL` +
		fmt.Sprintf(` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT %d`, clampLimit(limit))
	rows, err := r.db.QueryContext(ctx, q, vals...)
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: findings by asset %s: %w", attribute, err)
	}
	defer rows.Close()
	out := []rulesuggest.Count{}
	for rows.Next() {
		var c rulesuggest.Count
		if err := rows.Scan(&c.Value, &c.N); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan findings by asset: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

var _ rulesuggest.ContentStore = (*RuleSuggestionRepository)(nil)

// InternalDomainSuffixes returns the parent domains of the tenant's live
// domain and subdomain assets in the internal scope that the data scope
// admits, most names first. Only parents of three labels or more count
// ("app.corp.example.com" gives "corp.example.com"): a registrable domain
// also names public hosts.
func (r *RuleSuggestionRepository) InternalDomainSuffixes(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]rulesuggest.Count, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	args := &sqlArgs{}
	q := `SELECT p.suffix, count(*) FROM assets a
		CROSS JOIN LATERAL (SELECT substr(lower(a.name), strpos(a.name, '.') + 1) AS suffix) p
		WHERE a.tenant_id = ` + args.add(tenantID.String()) + ` AND a.deleted_at IS NULL
			AND a.asset_type IN ('domain', 'subdomain') AND a.scope = 'internal'
			AND length(p.suffix) - length(replace(p.suffix, '.', '')) >= 2` +
		args.scope("a.id", scope) +
		fmt.Sprintf(` GROUP BY p.suffix ORDER BY 2 DESC, 1 LIMIT %d`, clampLimit(limit))
	rows, err := r.db.QueryContext(ctx, q, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: internal domains: %w", err)
	}
	defer rows.Close()
	out := []rulesuggest.Count{}
	for rows.Next() {
		var c rulesuggest.Count
		if err := rows.Scan(&c.Value, &c.N); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan internal domain: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

var _ rulesuggest.TicketingStore = (*RuleSuggestionRepository)(nil)

// JiraIntegrations returns the tenant's Jira ticketing integrations and
// their configuration.
func (r *RuleSuggestionRepository) JiraIntegrations(ctx context.Context, tenantID shared.ID, limit int) ([]rulesuggest.TicketingIntegration, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	rows, err := r.db.QueryContext(ctx, `SELECT id, name, COALESCE(config, '{}'::jsonb) FROM integrations
		WHERE tenant_id = $1 AND category = 'ticketing' AND provider = 'jira'
		ORDER BY name, id LIMIT `+fmt.Sprint(clampLimit(limit)), tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: jira integrations: %w", err)
	}
	defer rows.Close()
	out := []rulesuggest.TicketingIntegration{}
	for rows.Next() {
		var (
			in  rulesuggest.TicketingIntegration
			raw []byte
		)
		if err := rows.Scan(&in.ID, &in.Name, &raw); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan jira integration: %w", err)
		}
		if json.Unmarshal(raw, &in.Config) != nil {
			in.Config = nil // a configuration that does not read routes nothing
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// MappedFindingProjects returns "<integration id>/<PROJECT KEY>" of the
// tenant's finding field mappings.
func (r *RuleSuggestionRepository) MappedFindingProjects(ctx context.Context, tenantID shared.ID) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	rows, err := r.db.QueryContext(ctx, `SELECT integration_id::text || '/' || upper(project_key) FROM ticket_mapping_profiles
		WHERE tenant_id = $1 AND object_kind = 'finding' LIMIT 1000`, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: mapped projects: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan mapped project: %w", err)
		}
		out[k] = true
	}
	return out, rows.Err()
}
