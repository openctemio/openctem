package postgres

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ cirun.BuiltinVerdictReader = (*CIRunRepository)(nil)

// GateJudgedUnderBuiltin reports whether the tenant has a run verdict judged
// in enforce mode whose policy source is not the organization's own policy
// (the built-in enforce mode may have decided it). A verdict judged in warn
// mode never counts, so an organization on the warn default stays on it. The
// tenant's runs are read through idx_ci_runs_tenant_created and the first
// match ends the read.
func (r *CIRunRepository) GateJudgedUnderBuiltin(ctx context.Context, tenantID shared.ID) (bool, error) {
	var judged bool
	err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM ci_runs
			WHERE tenant_id = $1 AND verdict IS NOT NULL
			AND verdict_detail->'policy'->>'mode' = $2
			AND COALESCE(verdict_detail->'policy'->>'source', '') <> $3)`,
		tenantID.String(), cirun.ModeEnforce, cirun.ScopeTenant).Scan(&judged)
	if err != nil {
		return false, fmt.Errorf("read ci gate verdicts: %w", err)
	}
	return judged, nil
}
