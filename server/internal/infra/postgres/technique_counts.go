package postgres

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/simulation"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// pentestDetailSQL is a pentest field of a finding, "" when it is not set.
// Older findings nest them under "pentest" (toUnifiedPentestFindingResponse).
func pentestDetailSQL(key string) string {
	return fmt.Sprintf(`COALESCE(NULLIF(metadata->>'%[1]s', ''), metadata->'pentest'->>'%[1]s', '')`, key)
}

// CountByTechnique counts the findings the filter selects per ATT&CK
// technique, OWASP category and severity. The filter is the one of List, so
// a caller is told of no finding the list would not show.
func (r *FindingRepository) CountByTechnique(ctx context.Context, filter vulnerability.FindingFilter) ([]pentest.TechniqueCount, error) {
	where, args := r.buildWhereClause(filter)
	if filter.TenantID == nil || where == "" {
		return nil, fmt.Errorf("%w: tenant is required", shared.ErrValidation)
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+pentestDetailSQL("mitre_technique_id")+`, `+pentestDetailSQL("owasp_category")+`, severity, COUNT(*)
		FROM findings WHERE `+where+` GROUP BY 1, 2, 3 ORDER BY 1, 2, 3`, args...)
	if err != nil {
		return nil, fmt.Errorf("count findings by technique: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []pentest.TechniqueCount{}
	for rows.Next() {
		var c pentest.TechniqueCount
		if err := rows.Scan(&c.TechniqueID, &c.OWASPCategory, &c.Severity, &c.Count); err != nil {
			return nil, fmt.Errorf("count findings by technique: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountByTechnique counts an organization's simulations per ATT&CK tactic,
// technique and last result.
func (r *SimulationRepository) CountByTechnique(ctx context.Context, tenantID shared.ID) ([]simulation.TechniqueCount, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT COALESCE(mitre_tactic, ''), COALESCE(mitre_technique_id, ''),
			COALESCE(MAX(mitre_technique_name), ''), COALESCE(last_result, ''), COUNT(*)
		FROM attack_simulations
		WHERE tenant_id = $1 AND COALESCE(mitre_technique_id, '') <> ''
		GROUP BY 1, 2, 4 ORDER BY 1, 2, 4`, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("count simulations by technique: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []simulation.TechniqueCount{}
	for rows.Next() {
		var c simulation.TechniqueCount
		if err := rows.Scan(&c.Tactic, &c.TechniqueID, &c.TechniqueName, &c.LastResult, &c.Count); err != nil {
			return nil, fmt.Errorf("count simulations by technique: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
