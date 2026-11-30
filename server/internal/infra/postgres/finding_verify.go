package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MarkVerified records who verified the fix of a resolved finding, once. The
// write is one conditional statement: it applies only while the finding is
// resolved and has no verifier, so the first verifier is kept even when two
// people verify at the same moment. It answers false when nothing was
// written (the finding is not resolved, already verified, or not this
// tenant's). Tenant-scoped.
func (r *FindingRepository) MarkVerified(ctx context.Context, tenantID, findingID, verifiedBy shared.ID, at time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE findings
		   SET verified_at = $3, verified_by = $4, updated_at = $3
		 WHERE tenant_id = $1 AND id = $2 AND status = 'resolved' AND verified_at IS NULL`,
		tenantID.String(), findingID.String(), at, verifiedBy.String())
	if err != nil {
		return false, fmt.Errorf("mark finding verified: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("mark finding verified: %w", err)
	}
	return n == 1, nil
}
