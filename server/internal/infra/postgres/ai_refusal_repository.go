package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AIRefusals remembers which model connections are refused. A nil tenant is the
// connection of the platform.
type AIRefusals struct{ db *DB }

// NewAIRefusals creates the store.
func NewAIRefusals(db *DB) *AIRefusals { return &AIRefusals{db: db} }

func optionalTenant(id *shared.ID) any {
	if id == nil {
		return nil
	}
	return id.String()
}

// Refused records a refused call and claims the notice for one caller.
func (r *AIRefusals) Refused(ctx context.Context, connection string, tenantID *shared.ID, reason string, now, quietBefore time.Time) (bool, error) {
	tenant := optionalTenant(tenantID)
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO ai_connection_refusals AS r (connection, tenant_id, reason, since, last_at) VALUES ($1, $2, $3, $4, $4)
		ON CONFLICT (connection) DO UPDATE SET reason = $3, last_at = $4,
			since = CASE WHEN r.last_at < $5 THEN $4 ELSE r.since END,
			told_at = CASE WHEN r.last_at < $5 THEN NULL ELSE r.told_at END`,
		connection, tenant, reason, now, quietBefore); err != nil {
		return false, err
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE ai_connection_refusals SET told_at = $3
		WHERE connection = $1 AND tenant_id IS NOT DISTINCT FROM $2::uuid AND told_at IS NULL`, connection, tenant, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// NotTold gives the claim of a notice back.
func (r *AIRefusals) NotTold(ctx context.Context, connection string, tenantID *shared.ID) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE ai_connection_refusals SET told_at = NULL WHERE connection = $1 AND tenant_id IS NOT DISTINCT FROM $2::uuid`,
		connection, optionalTenant(tenantID))
	return err
}

// Answered forgets the refusal of a connection.
func (r *AIRefusals) Answered(ctx context.Context, connection string, tenantID *shared.ID) (bool, error) {
	var told bool
	err := r.db.QueryRowContext(ctx, `
		DELETE FROM ai_connection_refusals WHERE connection = $1 AND tenant_id IS NOT DISTINCT FROM $2::uuid
		RETURNING told_at IS NOT NULL`, connection, optionalTenant(tenantID)).Scan(&told)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return told, err
}
