package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SessionOrganizationMarks keeps what a session already did at an
// organization's door (session_organization_marks): auth.EntryMarks.
type SessionOrganizationMarks struct {
	db *sql.DB
}

// NewSessionOrganizationMarks creates the store.
func NewSessionOrganizationMarks(db *sql.DB) *SessionOrganizationMarks {
	return &SessionOrganizationMarks{db: db}
}

// Mark keeps the outcome and reports whether it is new. Of requests that
// arrive together one gets true.
func (r *SessionOrganizationMarks) Mark(ctx context.Context, sessionID, tenantID shared.ID, outcome string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO session_organization_marks (session_id, tenant_id, outcome)
		VALUES ($1, $2, $3)
		ON CONFLICT ON CONSTRAINT pk_session_organization_marks DO NOTHING`,
		sessionID.String(), tenantID.String(), outcome)
	if err != nil {
		return false, fmt.Errorf("mark session at organization: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("mark session at organization: %w", err)
	}
	return n == 1, nil
}

// Unmark drops the outcome.
func (r *SessionOrganizationMarks) Unmark(ctx context.Context, sessionID, tenantID shared.ID, outcome string) error {
	if _, err := r.db.ExecContext(ctx, `
		DELETE FROM session_organization_marks
		 WHERE session_id = $1 AND tenant_id = $2 AND outcome = $3`,
		sessionID.String(), tenantID.String(), outcome); err != nil {
		return fmt.Errorf("unmark session at organization: %w", err)
	}
	return nil
}
