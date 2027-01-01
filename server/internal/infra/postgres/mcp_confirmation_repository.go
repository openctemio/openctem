package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ mcpoauth.ConfirmationRepository = (*MCPOAuthRepository)(nil)

// mcpJSON is a JSON value for a jsonb parameter, or NULL when empty.
func mcpJSON(raw json.RawMessage) *string {
	if len(raw) == 0 {
		return nil
	}
	s := string(raw)
	return &s
}

func mcpSummaryJSON(c *mcpoauth.Confirmation) (*string, error) {
	if c.SummaryCode == "" || len(c.SummaryParams) == 0 {
		return nil, nil //nolint:nilnil // stored as NULL
	}
	b, err := json.Marshal(c.SummaryParams)
	if err != nil {
		return nil, fmt.Errorf("mcp confirmation summary values: %w", err)
	}
	return mcpJSON(b), nil
}

// CreateConfirmation implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) CreateConfirmation(ctx context.Context, c *mcpoauth.Confirmation) error {
	params, err := mcpSummaryJSON(c)
	if err != nil {
		return err
	}
	if c.Status != mcpoauth.ConfirmationPending {
		return insertMCPConfirmation(ctx, r.db, c, params)
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		// One at a time for each connection, so that the count holds.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('mcp-confirmation:' || $1::text, 0))`, c.GrantID.String()); err != nil {
			return fmt.Errorf("lock mcp confirmations: %w", err)
		}
		var waiting int
		if err := tx.QueryRowContext(ctx, `
			SELECT count(*) FROM mcp_action_confirmations
			 WHERE tenant_id = $1 AND grant_id = $2 AND status = 'pending' AND expires_at > $3`,
			c.TenantID.String(), c.GrantID.String(), c.CreatedAt).Scan(&waiting); err != nil {
			return fmt.Errorf("count mcp confirmations: %w", err)
		}
		if waiting >= mcpoauth.MaxWaiting {
			return mcpoauth.ErrTooManyWaiting
		}
		return insertMCPConfirmation(ctx, tx, c, params)
	})
}

func insertMCPConfirmation(ctx context.Context, db interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}, c *mcpoauth.Confirmation, params *string) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO mcp_action_confirmations (id, tenant_id, grant_id, user_id, tool, args_digest, args, items,
			view_digest, summary, status, created_at, expires_at, decided_at, summary_code, summary_params)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb,
			$9, $10, $11::text, $12::timestamptz, $13, CASE WHEN $11::text = 'used' THEN $12::timestamptz END, NULLIF($14, ''), $15::jsonb)`,
		c.ID.String(), c.TenantID.String(), c.GrantID.String(), c.UserID.String(),
		c.Tool, c.ArgsDigest, string(c.Args), mcpJSON(c.Items), c.ViewDigest, c.Summary, string(c.Status), c.CreatedAt, c.ExpiresAt,
		c.SummaryCode, params)
	if err != nil {
		return fmt.Errorf("create mcp confirmation: %w", err)
	}
	return nil
}

// GetConfirmation implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) GetConfirmation(ctx context.Context, tenantID, userID, id shared.ID) (*mcpoauth.Confirmation, error) {
	c := mcpoauth.Confirmation{ID: id, TenantID: tenantID, UserID: userID}
	var (
		grant, st                   string
		args, items, params, result []byte
		decided                     sql.NullTime
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT a.grant_id::text, a.tool, a.args_digest, a.args, a.items, COALESCE(a.view_digest, ''), a.summary, a.status, a.created_at, a.expires_at, a.decided_at,
		       COALESCE(cl.name, ''), COALESCE(a.summary_code, ''), a.summary_params, a.result
		  FROM mcp_action_confirmations a
		  LEFT JOIN mcp_oauth_grants g ON g.id = a.grant_id AND g.tenant_id = a.tenant_id
		  LEFT JOIN mcp_oauth_clients cl ON cl.id = g.client_ref
		 WHERE a.tenant_id = $1 AND a.user_id = $2 AND a.id = $3`, tenantID.String(), userID.String(), id.String()).
		Scan(&grant, &c.Tool, &c.ArgsDigest, &args, &items, &c.ViewDigest, &c.Summary, &st, &c.CreatedAt, &c.ExpiresAt, &decided,
			&c.ClientName, &c.SummaryCode, &params, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, mcpoauth.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get mcp confirmation: %w", err)
	}
	c.GrantID, c.DecidedAt = shared.MustIDFromString(grant), decided.Time
	c.Status, c.Args, c.Items, c.Result = mcpoauth.ConfirmationStatus(st), args, items, result
	if c.SummaryCode != "" && len(params) > 0 {
		_ = json.Unmarshal(params, &c.SummaryParams) // values that do not decode leave the code with none
	}
	return &c, nil
}

// one runs an update that must hit exactly one row; else mcpoauth.ErrNotFound.
func (r *MCPOAuthRepository) one(ctx context.Context, what, q string, args ...any) error {
	res, err := r.db.ExecContext(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return mcpoauth.ErrNotFound
	}
	return nil
}

// ReplaceConfirmationView implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) ReplaceConfirmationView(ctx context.Context, c *mcpoauth.Confirmation, seen string, now time.Time) error {
	params, err := mcpSummaryJSON(c)
	if err != nil {
		return err
	}
	return r.one(ctx, "replace mcp confirmation view", `
		UPDATE mcp_action_confirmations
		   SET summary = $6, summary_code = NULLIF($7, ''), summary_params = $8::jsonb, items = $9::jsonb, view_digest = $10
		 WHERE tenant_id = $1 AND user_id = $2 AND id = $3 AND status = 'pending' AND expires_at > $4 AND view_digest = $5`,
		c.TenantID.String(), c.UserID.String(), c.ID.String(), now, seen, c.Summary, c.SummaryCode, params, mcpJSON(c.Items), c.ViewDigest)
}

// DenyConfirmation implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) DenyConfirmation(ctx context.Context, tenantID, userID, id shared.ID, now time.Time) error {
	return r.one(ctx, "deny mcp confirmation", `
		UPDATE mcp_action_confirmations SET status = 'denied', decided_at = $4
		 WHERE tenant_id = $1 AND user_id = $2 AND id = $3 AND status = 'pending' AND expires_at > $4`,
		tenantID.String(), userID.String(), id.String(), now)
}

// ClaimConfirmation implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) ClaimConfirmation(ctx context.Context, tenantID, userID, id shared.ID, seen string, now time.Time) error {
	return r.one(ctx, "claim mcp confirmation", `
		UPDATE mcp_action_confirmations SET status = 'used', decided_at = $4
		 WHERE tenant_id = $1 AND user_id = $2 AND id = $3 AND status = 'pending' AND expires_at > $4 AND view_digest = $5`,
		tenantID.String(), userID.String(), id.String(), now, seen)
}

// SaveConfirmationResult implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) SaveConfirmationResult(ctx context.Context, tenantID, id shared.ID, result json.RawMessage) error {
	return r.one(ctx, "save mcp confirmation result", `
		UPDATE mcp_action_confirmations SET result = $3::jsonb
		 WHERE tenant_id = $1 AND id = $2 AND status = 'used' AND result IS NULL`,
		tenantID.String(), id.String(), string(result))
}
