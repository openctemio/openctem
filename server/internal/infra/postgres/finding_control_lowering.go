package postgres

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// openOnControlledAssetIDsSQL lists the open findings of the organization $1
// on an asset with an active control: the only ones the end of the notice
// period can move (docs/specs/compensating-controls-and-priority.md).
var openOnControlledAssetIDsSQL = `
	SELECT f.id FROM findings f
	WHERE f.tenant_id = $1 AND ` + vulnerability.OpenStatusSQL("f.status") + `
	  AND f.asset_id IN (
		SELECT cca.asset_id FROM compensating_control_assets cca
		JOIN compensating_controls cc ON cc.id = cca.control_id
		WHERE cc.tenant_id = $1 AND cc.status = 'active')
	ORDER BY f.id`

// ListOpenIDsOnControlledAssets returns the ids of those findings.
// Security: Requires tenantID to prevent cross-tenant data access.
func (r *FindingRepository) ListOpenIDsOnControlledAssets(ctx context.Context, tenantID shared.ID) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, openOnControlledAssetIDsSQL, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list findings on controlled assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan finding id: %w", err)
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("parse finding id: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
