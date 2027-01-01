package postgres

import (
	"context"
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
func (r *AIRefusals) Refused(ctx context.Context, connection, model string, tenantID *shared.ID, reason string, now, quietBefore, noticeBefore time.Time) (bool, error) {
	tenant := optionalTenant(tenantID)
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO ai_connection_refusals AS r (connection, model, tenant_id, reason, since, last_at) VALUES ($1, $2, $3, $4, $5, $5)
		ON CONFLICT (connection, model) DO UPDATE SET reason = $4, last_at = $5, ended_at = NULL,
			since = CASE WHEN r.ended_at IS NOT NULL OR r.last_at < $6 THEN $5 ELSE r.since END,
			told_at = CASE WHEN r.ended_at IS NOT NULL OR r.last_at < $6 THEN NULL ELSE r.told_at END`,
		connection, model, tenant, reason, now, quietBefore); err != nil {
		return false, err
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE ai_connection_refusals SET told_at = $4, noticed_at = $4
		WHERE connection = $1 AND model = $2 AND tenant_id IS NOT DISTINCT FROM $3::uuid AND told_at IS NULL
		  AND NOT EXISTS (SELECT 1 FROM ai_connection_refusals o WHERE o.connection = $1 AND o.noticed_at > $5)`,
		connection, model, tenant, now, noticeBefore)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// NotTold gives the claim of a notice back.
func (r *AIRefusals) NotTold(ctx context.Context, connection, model string, tenantID *shared.ID) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE ai_connection_refusals SET told_at = NULL, noticed_at = NULL
		WHERE connection = $1 AND model = $2 AND tenant_id IS NOT DISTINCT FROM $3::uuid`,
		connection, model, optionalTenant(tenantID))
	return err
}

// Answered ends the refusals of a connection and of the model that answered.
// The rows stay: they hold when the connection was last told of.
func (r *AIRefusals) Answered(ctx context.Context, connection, model string, tenantID *shared.ID, now time.Time) (bool, error) {
	var told bool
	err := r.db.QueryRowContext(ctx, `
		WITH open AS (
			SELECT model, told_at IS NOT NULL AS told FROM ai_connection_refusals
			WHERE connection = $1 AND model IN ('', $2) AND tenant_id IS NOT DISTINCT FROM $3::uuid AND ended_at IS NULL
			FOR UPDATE
		), ended AS (
			UPDATE ai_connection_refusals r SET ended_at = $4, told_at = NULL
			FROM open WHERE r.connection = $1 AND r.model = open.model
			RETURNING open.told
		)
		SELECT COALESCE(bool_or(told), false) FROM ended`, connection, model, optionalTenant(tenantID), now).Scan(&told)
	return told, err
}
