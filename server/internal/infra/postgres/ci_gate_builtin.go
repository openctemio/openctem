package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ cirun.BuiltinVerdictReader = (*CIRunRepository)(nil)

// builtinEnforceCutoff ends the set of organizations that keep the built-in
// gate in enforce mode: those the gate had judged in enforce mode under the
// built-in policy before warn became the default (2026-12-17). The set never
// grows: an organization created or judged later is on the warn default
// until its own policy says otherwise, whatever one repository switches on.
var builtinEnforceCutoff = time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

// GateBuiltinEnforce reports whether the organization keeps the built-in
// gate in enforce mode. The answer is stored on the tenant
// (tenants.ci_builtin_enforce): a repository or business unit policy that
// turns blocking on later never changes it. The first read of an
// organization decides it from the runs judged before the cutoff and stores
// it (one bounded read through idx_ci_runs_tenant_created, once per
// organization); every later read is one primary-key read of the tenant.
func (r *CIRunRepository) GateBuiltinEnforce(ctx context.Context, tenantID shared.ID) (bool, error) {
	var flag sql.NullBool
	err := r.db.QueryRowContext(ctx,
		`SELECT ci_builtin_enforce FROM tenants WHERE id = $1`, tenantID.String()).Scan(&flag)
	if err != nil {
		return false, fmt.Errorf("read ci gate built-in mode: %w", err)
	}
	if flag.Valid {
		return flag.Bool, nil
	}
	// Decide once. The condition keeps a concurrent decision (same inputs,
	// same answer) from being overwritten, and an organization created after
	// the cutoff has no runs to look at.
	err = r.db.QueryRowContext(ctx, `
		UPDATE tenants t SET ci_builtin_enforce = (
			t.created_at < $2 AND EXISTS (SELECT 1 FROM ci_runs
				WHERE tenant_id = t.id AND created_at < $2 AND verdict IS NOT NULL
				AND verdict_detail->'policy'->>'mode' = $3
				AND COALESCE(verdict_detail->'policy'->>'source', '') <> $4))
		WHERE t.id = $1 AND t.ci_builtin_enforce IS NULL
		RETURNING t.ci_builtin_enforce`,
		tenantID.String(), builtinEnforceCutoff, cirun.ModeEnforce, cirun.ScopeTenant).Scan(&flag)
	if err == sql.ErrNoRows { // decided by someone else in between
		err = r.db.QueryRowContext(ctx,
			`SELECT COALESCE(ci_builtin_enforce, false) FROM tenants WHERE id = $1`, tenantID.String()).Scan(&flag)
	}
	if err != nil {
		return false, fmt.Errorf("decide ci gate built-in mode: %w", err)
	}
	return flag.Bool, nil
}
