package postgres

import (
	"context"
	"database/sql"
	"errors"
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
// With ReplaceNewer, a stored entry whose source_updated_at is older than
// the new one has its timeline activity's content replaced in place (the
// one "edited" entry of a comment shows the latest text); an equal or older
// edit changes nothing. The finding must belong to the entry's tenant: the
// key's foreign key is on (finding_id, tenant_id), so another tenant's
// finding id fails.
func (r *TrackerHistoryRepository) Import(ctx context.Context, e appjira.TrackerHistoryEntry) (bool, error) {
	if e.Activity == nil || e.Activity.TenantID() != e.TenantID || e.Activity.FindingID() != e.FindingID {
		return false, fmt.Errorf("tracker history: the activity does not match the entry")
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var updatedAt sql.NullTime
	if e.SourceUpdatedAt != nil {
		updatedAt = sql.NullTime{Time: *e.SourceUpdatedAt, Valid: true}
	}
	// RETURNING gives a row when the key is new (inserted) or when a newer
	// edit replaced it; nothing on a repeat.
	var activityID sql.NullString
	var inserted bool
	err = tx.QueryRowContext(ctx, `
		INSERT INTO tracker_history_imports
			(tenant_id, finding_id, integration_id, kind, external_id, issue_key, activity_id, source_updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, finding_id, integration_id, kind, external_id) DO UPDATE
			SET source_updated_at = EXCLUDED.source_updated_at, imported_at = now()
			WHERE $9::boolean
			  AND EXCLUDED.source_updated_at IS NOT NULL
			  AND (tracker_history_imports.source_updated_at IS NULL
			       OR EXCLUDED.source_updated_at > tracker_history_imports.source_updated_at)
		RETURNING activity_id, (xmax = 0)`,
		e.TenantID.String(), e.FindingID.String(), e.IntegrationID.String(), e.Kind, e.ExternalID, e.IssueKey,
		e.Activity.ID().String(), updatedAt, e.ReplaceNewer).Scan(&activityID, &inserted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("record tracker history key: %w", err)
	}
	if inserted {
		if err := insertFindingActivity(ctx, tx, e.Activity); err != nil {
			return false, err
		}
	} else {
		changes, err := e.Activity.ChangesJSON()
		if err != nil {
			return false, fmt.Errorf("encode tracker history: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE finding_activities SET changes = $4
			WHERE tenant_id = $1 AND finding_id = $2 AND id = $3`,
			e.TenantID.String(), e.FindingID.String(), activityID.String, changes); err != nil {
			return false, fmt.Errorf("replace tracker history entry: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit: %w", err)
	}
	return true, nil
}
