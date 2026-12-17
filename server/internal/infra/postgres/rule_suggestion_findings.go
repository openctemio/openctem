package postgres

// Open finding and asset type counts behind rule suggestions for SLA
// policies and finding assignment rules, within the caller's data scope.
// Design: server/docs/architecture/rule-suggestions.md.

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/rulesuggest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var _ rulesuggest.FindingStore = (*RuleSuggestionRepository)(nil)

// OpenFindingCount counts the tenant's open findings the caller may see
// (findingVisibleCond: the data scope over the finding's asset and assignee,
// and the pentest member rule), of these severities (all when empty), only
// known exploited ones with kevOnly. Pentest findings are left out of the
// count: SLA and assignment suggestions are about scanner findings.
func (r *RuleSuggestionRepository) OpenFindingCount(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, severities []string, kevOnly bool) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	visible, vals := findingVisibleCond(ctx, "f", "$1", scope, []any{tenantID.String()})
	args := &sqlArgs{vals: vals}
	q := `SELECT count(*) FROM findings f WHERE f.tenant_id = $1 AND f.source <> 'pentest' AND ` +
		vulnerability.OpenStatusSQL("f.status") + ` AND ` + visible
	if len(severities) > 0 {
		q += ` AND f.severity = ANY(` + args.add(pq.Array(severities)) + `::text[])`
	}
	if kevOnly {
		q += ` AND f.is_in_kev IS TRUE`
	}
	var n int
	if err := r.db.QueryRowContext(ctx, q, args.vals...).Scan(&n); err != nil {
		return 0, fmt.Errorf("rule suggestions: open findings: %w", err)
	}
	return n, nil
}

// AssetTypeCounts returns the asset types of the tenant's live assets the
// scope admits, most used first.
func (r *RuleSuggestionRepository) AssetTypeCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]rulesuggest.Count, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	args := &sqlArgs{}
	q := `SELECT a.asset_type, count(*) FROM assets a WHERE a.tenant_id = ` + args.add(tenantID.String()) +
		` AND a.deleted_at IS NULL` + args.scope("a.id", scope) +
		fmt.Sprintf(` GROUP BY a.asset_type ORDER BY count(*) DESC, a.asset_type LIMIT %d`, clampLimit(limit))
	rows, err := r.db.QueryContext(ctx, q, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: asset types: %w", err)
	}
	defer rows.Close()
	out := []rulesuggest.Count{}
	for rows.Next() {
		var c rulesuggest.Count
		if err := rows.Scan(&c.Value, &c.N); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan asset type: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
