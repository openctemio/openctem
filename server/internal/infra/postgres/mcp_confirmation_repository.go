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

// CreateConfirmation implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) CreateConfirmation(ctx context.Context, c *mcpoauth.Confirmation) (bool, error) {
	var params *string
	if c.SummaryCode != "" && len(c.SummaryParams) > 0 {
		b, err := json.Marshal(c.SummaryParams)
		if err != nil {
			return false, fmt.Errorf("mcp confirmation summary values: %w", err)
		}
		js := string(b)
		params = &js
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("create mcp confirmation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Requests of one person take turns, so calls that cross can neither go
	// over a limit together nor ask the same thing twice.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('mcp-confirm:' || $1 || ':' || $2, 0))`,
		c.TenantID.String(), c.UserID.String()); err != nil {
		return false, fmt.Errorf("create mcp confirmation: %w", err)
	}
	waits, err := sameActionWaits(ctx, tx, c, params)
	if err != nil {
		return false, err
	}
	if waits {
		return false, nil
	}
	if err := confirmationAllowed(ctx, tx, c); err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO mcp_action_confirmations (id, tenant_id, grant_id, user_id, tool, args_digest, summary, status, created_at, expires_at, summary_code, summary_params)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8, $9, NULLIF($10, ''), $11::jsonb)`,
		c.ID.String(), c.TenantID.String(), c.GrantID.String(), c.UserID.String(), c.Tool, c.ArgsDigest, c.Summary, c.CreatedAt, c.ExpiresAt,
		c.SummaryCode, params)
	if err != nil {
		return false, fmt.Errorf("create mcp confirmation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("create mcp confirmation: %w", err)
	}
	return true, nil
}

// sameActionWaits points c at the confirmation its connection already waits
// for with the same action and the same text. One with another text shows what
// is no longer so, and one about to end would close while the person reads it:
// both end here, and the person is asked anew.
func sameActionWaits(ctx context.Context, tx *sql.Tx, c *mcpoauth.Confirmation, params *string) (bool, error) {
	args := []any{c.TenantID.String(), c.UserID.String(), c.GrantID.String(), c.Tool, c.ArgsDigest, c.CreatedAt}
	var (
		id                 string
		createdAt, expires time.Time
	)
	err := tx.QueryRowContext(ctx, `
		SELECT id, created_at, expires_at FROM mcp_action_confirmations
		 WHERE tenant_id = $1 AND user_id = $2 AND grant_id = $3 AND tool = $4 AND args_digest = $5
		   AND status = 'pending' AND expires_at > $6 AND expires_at >= $10
		   AND summary = $7 AND summary_code IS NOT DISTINCT FROM NULLIF($8, '') AND summary_params IS NOT DISTINCT FROM $9::jsonb
		 ORDER BY expires_at DESC LIMIT 1`, append(args, c.Summary, c.SummaryCode, params, c.CreatedAt.Add(mcpoauth.MinConfirmationLeft))...).Scan(&id, &createdAt, &expires)
	if err == nil {
		c.ID, c.CreatedAt, c.ExpiresAt = shared.MustIDFromString(id), createdAt, expires
		return true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("find the waiting mcp confirmation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE mcp_action_confirmations SET expires_at = $6
		 WHERE tenant_id = $1 AND user_id = $2 AND grant_id = $3 AND tool = $4 AND args_digest = $5
		   AND status = 'pending' AND expires_at > $6`, args...); err != nil {
		return false, fmt.Errorf("end the earlier mcp confirmation: %w", err)
	}
	return false, nil
}

// confirmationAllowed checks the limits of c's application and person, over
// every connection they have in the organization: connecting again does not
// start a new count. The hour counts what the person did not approve (an
// expired one stays pending); approved ones are changes, which have their own
// limit. The caller holds the person's lock.
func confirmationAllowed(ctx context.Context, tx *sql.Tx, c *mcpoauth.Confirmation) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT a.id, a.created_at, a.expires_at, a.status = 'pending' AND a.expires_at > $4, a.created_at > $5
		  FROM mcp_action_confirmations a
		  JOIN mcp_oauth_grants g ON g.id = a.grant_id
		 WHERE a.tenant_id = $1 AND a.user_id = $2 AND g.tenant_id = $1 AND g.user_id = $2
		   AND g.client_ref = (SELECT client_ref FROM mcp_oauth_grants WHERE id = $3 AND tenant_id = $1)
		   AND a.status IN ('pending', 'denied') AND (a.expires_at > $4 OR a.created_at > $5)
		 ORDER BY a.expires_at, a.id`,
		c.TenantID.String(), c.UserID.String(), c.GrantID.String(), c.CreatedAt, c.CreatedAt.Add(-time.Hour))
	if err != nil {
		return fmt.Errorf("count mcp confirmations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var (
		limit   mcpoauth.ConfirmationLimitError
		inHour  int
		firstAt time.Time
	)
	for rows.Next() {
		var (
			id                 string
			createdAt, expires time.Time
			waits, counts      bool
		)
		if err := rows.Scan(&id, &createdAt, &expires, &waits, &counts); err != nil {
			return fmt.Errorf("count mcp confirmations: %w", err)
		}
		if waits {
			limit.Waiting = append(limit.Waiting, mcpoauth.WaitingConfirmation{ID: shared.MustIDFromString(id), ExpiresAt: expires})
		}
		if counts {
			inHour++
			if firstAt.IsZero() || createdAt.Before(firstAt) {
				firstAt = createdAt
			}
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("count mcp confirmations: %w", err)
	}
	if len(limit.Waiting) >= mcpoauth.MaxWaitingConfirmations {
		limit.RetryAt = limit.Waiting[0].ExpiresAt
	}
	if inHour >= mcpoauth.MaxConfirmationsPerHour {
		limit.HourFull = true
		if at := firstAt.Add(time.Hour); at.After(limit.RetryAt) {
			limit.RetryAt = at
		}
	}
	if !limit.RetryAt.IsZero() {
		return &limit
	}
	return nil
}

// GetConfirmation implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) GetConfirmation(ctx context.Context, tenantID, userID, id shared.ID) (*mcpoauth.Confirmation, error) {
	var (
		c                      mcpoauth.Confirmation
		cid, tid, gid, uid, st string
		code                   string
		params                 []byte
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT a.id, a.tenant_id, a.grant_id, a.user_id, a.tool, a.args_digest, a.summary, a.status, a.created_at, a.expires_at, cl.name,
		       COALESCE(a.summary_code, ''), a.summary_params
		  FROM mcp_action_confirmations a
		  JOIN mcp_oauth_grants g ON g.id = a.grant_id
		  JOIN mcp_oauth_clients cl ON cl.id = g.client_ref
		 WHERE a.tenant_id = $1 AND a.user_id = $2 AND a.id = $3`, tenantID.String(), userID.String(), id.String()).
		Scan(&cid, &tid, &gid, &uid, &c.Tool, &c.ArgsDigest, &c.Summary, &st, &c.CreatedAt, &c.ExpiresAt, &c.ClientName, &code, &params)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, mcpoauth.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get mcp confirmation: %w", err)
	}
	c.ID, c.TenantID, c.GrantID, c.UserID = shared.MustIDFromString(cid), shared.MustIDFromString(tid), shared.MustIDFromString(gid), shared.MustIDFromString(uid)
	c.Status = mcpoauth.ConfirmationStatus(st)
	if code != "" {
		c.SummaryCode = code
		if len(params) > 0 {
			_ = json.Unmarshal(params, &c.SummaryParams) // values that do not decode leave the code with none
		}
	}
	return &c, nil
}

// DecideConfirmation implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) DecideConfirmation(ctx context.Context, tenantID, userID, id shared.ID, approve bool, now time.Time) error {
	// An approval starts the time the application has to use it; a refusal
	// leaves the expiry as it was. Only a pending row is decided, so a second
	// press cannot extend it.
	status := mcpoauth.ConfirmationDenied
	var useUntil any
	if approve {
		status = mcpoauth.ConfirmationApproved
		useUntil = now.Add(mcpoauth.ConfirmationUseTTL)
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE mcp_action_confirmations SET status = $4, decided_at = $5, expires_at = COALESCE($6::timestamptz, expires_at)
		 WHERE tenant_id = $1 AND user_id = $2 AND id = $3 AND status = 'pending' AND expires_at > $5`,
		tenantID.String(), userID.String(), id.String(), string(status), now, useUntil)
	if err != nil {
		return fmt.Errorf("decide mcp confirmation: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return mcpoauth.ErrNotFound
	}
	return nil
}

// UseConfirmation implements mcpoauth.ConfirmationRepository.
func (r *MCPOAuthRepository) UseConfirmation(ctx context.Context, tenantID, grantID, id shared.ID, tool, digest string, now time.Time) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE mcp_action_confirmations SET status = 'used'
		 WHERE tenant_id = $1 AND grant_id = $2 AND id = $3 AND tool = $4 AND args_digest = $5
		   AND status = 'approved' AND expires_at > $6`,
		tenantID.String(), grantID.String(), id.String(), tool, digest, now)
	if err != nil {
		return fmt.Errorf("use mcp confirmation: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return mcpoauth.ErrConfirmationRequired
	}
	return nil
}
