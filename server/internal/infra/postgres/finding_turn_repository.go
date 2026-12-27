package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// TurnSignals says which of ids have a waiting status request and which a
// retest within its time. Ids with neither are left out.
func (r *FindingRepository) TurnSignals(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingTurnSignals, error) {
	arg := make([]string, len(ids))
	for i, id := range ids {
		arg[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT finding_id, true FROM finding_status_approvals
		WHERE tenant_id = $1 AND finding_id = ANY($2::uuid[]) AND status = 'pending'
		UNION ALL
		SELECT finding_id, false FROM finding_retests
		WHERE tenant_id = $1 AND finding_id = ANY($2::uuid[]) AND status = 'pending' AND deadline_at > now()`,
		tenantID.String(), pq.Array(arg))
	if err != nil {
		return nil, fmt.Errorf("read finding turns: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]vulnerability.FindingTurnSignals{}
	for rows.Next() {
		var id string
		var request bool
		if err := rows.Scan(&id, &request); err != nil {
			return nil, fmt.Errorf("scan finding turn: %w", err)
		}
		fid, err := shared.IDFromString(id)
		if err != nil {
			return nil, err
		}
		s := out[fid]
		s.RequestWaiting = s.RequestWaiting || request
		s.RetestRunning = s.RetestRunning || !request
		out[fid] = s
	}
	return out, rows.Err()
}
