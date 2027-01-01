package postgres

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var _ vulnerability.ConfirmerReader = (*FindingRepository)(nil)

// ConfirmerCandidates lists the people of the tenant who may act now and hold
// findings:status, those in preferred first. Whether each may open a given
// finding is decided by the caller.
func (r *FindingRepository) ConfirmerCandidates(ctx context.Context, tenantID shared.ID, preferred []shared.ID, limit int) ([]vulnerability.Confirmer, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT m.user_id, u.name FROM tenant_members m
		JOIN users u ON u.id = m.user_id
		LEFT JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		WHERE m.tenant_id = $1 AND u.kind = 'person' AND btrim(u.name) <> '' AND `+effectiveHolderSQL("$2")+`
		ORDER BY (m.user_id = ANY($3::uuid[])) DESC, u.name, m.user_id
		LIMIT $4`,
		tenantID.String(), permission.FindingsStatus.String(), idArray(preferred), limit)
	if err != nil {
		return nil, fmt.Errorf("read who may confirm: %w", err)
	}
	defer rows.Close()
	var out []vulnerability.Confirmer
	for rows.Next() {
		var c vulnerability.Confirmer
		if err := rows.Scan(&c.ID, &c.Name); err != nil {
			return nil, fmt.Errorf("scan who may confirm: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
