package postgres

// The daily check of linked tracker issues (docs/architecture/ticketing-integration.md,
// "Deleted issues").

import (
	"context"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
)

// maxDriftBatch bounds one read of the daily check.
const maxDriftBatch = 1000

// LinksForDriftCheck lists active Jira links of every tenant whose issue was
// last confirmed before `before`, never-checked first. A platform read for
// the daily check (idx_ticket_links_drift_check); every link carries its
// tenant, and each one is then checked and changed in that tenant only.
func (r *TicketLinkRepository) LinksForDriftCheck(ctx context.Context, before time.Time, limit int) ([]*ticketlink.Link, error) {
	if limit <= 0 || limit > maxDriftBatch {
		limit = maxDriftBatch
	}
	return r.list(ctx, `SELECT `+tlCols+` FROM ticket_links
		WHERE state = 'active' AND provider = 'jira'
		  AND (drift_checked_at IS NULL OR drift_checked_at < $1)
		ORDER BY drift_checked_at NULLS FIRST, id
		LIMIT $2`, before, limit)
}

// MarkDriftChecked records that the daily check looked at the tenant's links.
func (r *TicketLinkRepository) MarkDriftChecked(ctx context.Context, tenantID shared.ID, ids []shared.ID, at time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := r.db.ExecContext(ctx, `UPDATE ticket_links SET drift_checked_at = $3
		WHERE tenant_id = $1 AND id = ANY($2::uuid[])`, tenantID.String(), pq.Array(tenantIDStrings(ids)), at); err != nil {
		return fmt.Errorf("mark ticket links checked: %w", err)
	}
	return nil
}
