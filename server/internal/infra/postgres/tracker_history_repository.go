package postgres

import (
	"context"
	"fmt"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
)

// TrackerHistoryRepository stores tracker comments and status changes copied
// into finding timelines (tracker_history_imports): the key of each entry
// and its timeline activity, written together.
type TrackerHistoryRepository struct {
	db *DB
}

// NewTrackerHistoryRepository creates the repository.
func NewTrackerHistoryRepository(db *DB) *TrackerHistoryRepository {
	return &TrackerHistoryRepository{db: db}
}

var _ appjira.TrackerHistoryStore = (*TrackerHistoryRepository)(nil)

// Import writes the entry's key and timeline activity in one transaction,
// unless the entry was already imported into that finding (false, nil).
// The finding must belong to the entry's tenant: the key's foreign key is on
// (finding_id, tenant_id), so another tenant's finding id fails.
func (r *TrackerHistoryRepository) Import(ctx context.Context, e appjira.TrackerHistoryEntry) (bool, error) {
	if e.Activity == nil || e.Activity.TenantID() != e.TenantID || e.Activity.FindingID() != e.FindingID {
		return false, fmt.Errorf("tracker history: the activity does not match the entry")
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO tracker_history_imports (tenant_id, finding_id, integration_id, kind, external_id, issue_key, activity_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id, finding_id, integration_id, kind, external_id) DO NOTHING`,
		e.TenantID.String(), e.FindingID.String(), e.IntegrationID.String(), e.Kind, e.ExternalID, e.IssueKey,
		e.Activity.ID().String())
	if err != nil {
		return false, fmt.Errorf("record tracker history key: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if err := insertFindingActivity(ctx, tx, e.Activity); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit: %w", err)
	}
	return true, nil
}
