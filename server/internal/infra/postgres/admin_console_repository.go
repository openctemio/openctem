package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AdminConsoleRepository persists platform admin console credentials and
// sessions (RFC-022). These tables are platform-level, not tenant-scoped.
type AdminConsoleRepository struct {
	db *DB
}

// NewAdminConsoleRepository creates a new AdminConsoleRepository.
func NewAdminConsoleRepository(db *DB) *AdminConsoleRepository {
	return &AdminConsoleRepository{db: db}
}

var _ admin.ConsoleRepository = (*AdminConsoleRepository)(nil)

// GetCredentials returns the admin's console credentials.
func (r *AdminConsoleRepository) GetCredentials(ctx context.Context, adminID shared.ID) (*admin.Credentials, error) {
	const q = `
		SELECT admin_id, COALESCE(mfa_secret_encrypted, ''), mfa_enabled, mfa_last_step, updated_at
		FROM admin_credentials WHERE admin_id = $1`
	var (
		c  admin.Credentials
		id string
	)
	err := r.db.QueryRowContext(ctx, q, adminID.String()).Scan(
		&id, &c.MFASecretEncrypted, &c.MFAEnabled, &c.MFALastStep, &c.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, admin.ErrCredentialsNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get admin credentials: %w", err)
	}
	parsed, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("get admin credentials: %w", err)
	}
	c.AdminID = parsed
	return &c, nil
}

// SaveCredentials upserts the admin's console credentials.
func (r *AdminConsoleRepository) SaveCredentials(ctx context.Context, c *admin.Credentials) error {
	const q = `
		INSERT INTO admin_credentials
		    (admin_id, mfa_secret_encrypted, mfa_enabled, mfa_last_step, updated_at)
		VALUES ($1, NULLIF($2, ''), $3, $4, NOW())
		ON CONFLICT (admin_id) DO UPDATE SET
		    mfa_secret_encrypted = EXCLUDED.mfa_secret_encrypted,
		    mfa_enabled = EXCLUDED.mfa_enabled,
		    mfa_last_step = EXCLUDED.mfa_last_step,
		    updated_at = NOW()`
	_, err := r.db.ExecContext(ctx, q,
		c.AdminID.String(), c.MFASecretEncrypted, c.MFAEnabled, c.MFALastStep,
	)
	if err != nil {
		return fmt.Errorf("save admin credentials: %w", err)
	}
	return nil
}

// DeleteCredentials removes the admin's second factor.
func (r *AdminConsoleRepository) DeleteCredentials(ctx context.Context, adminID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM admin_credentials WHERE admin_id = $1`, adminID.String()); err != nil {
		return fmt.Errorf("delete admin credentials: %w", err)
	}
	return nil
}

// AdvanceMFAStep records step as used only if it is newer than the last one,
// in a single statement so two concurrent requests cannot both use one code.
func (r *AdminConsoleRepository) AdvanceMFAStep(ctx context.Context, adminID shared.ID, step int64) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE admin_credentials SET mfa_last_step = $2, updated_at = NOW()
		 WHERE admin_id = $1 AND mfa_last_step < $2`,
		adminID.String(), step)
	if err != nil {
		return false, fmt.Errorf("advance admin mfa step: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("advance admin mfa step: %w", err)
	}
	return n == 1, nil
}

// CreateSession inserts a console session.
func (r *AdminConsoleRepository) CreateSession(ctx context.Context, s *admin.Session) error {
	const q = `
		INSERT INTO admin_sessions
		    (id, admin_id, token_hash, mfa_verified, created_at, expires_at, last_seen_at, ip, user_agent, auth_method,
		     pending_idp_issuer, pending_idp_subject)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULLIF($9, ''), $10, NULLIF($11, ''), NULLIF($12, ''))`
	method := s.AuthMethod
	if method == "" {
		method = admin.AuthMethodPassword
	}
	_, err := r.db.ExecContext(ctx, q,
		s.ID.String(), s.AdminID.String(), s.TokenHash, s.MFAVerified,
		s.CreatedAt, s.ExpiresAt, s.LastSeenAt, s.IP, s.UserAgent, method,
		s.PendingIdPIssuer, s.PendingIdPSubject)
	if err != nil {
		return fmt.Errorf("create admin session: %w", err)
	}
	return nil
}

// GetSessionByTokenHash looks a session up by its token hash.
func (r *AdminConsoleRepository) GetSessionByTokenHash(ctx context.Context, tokenHash string) (*admin.Session, error) {
	const q = `
		SELECT id, admin_id, token_hash, mfa_verified, created_at, expires_at, last_seen_at,
		       COALESCE(ip, ''), COALESCE(user_agent, ''), auth_method, step_up_at,
		       COALESCE(elevated_role, ''), elevated_until,
		       COALESCE(pending_idp_issuer, ''), COALESCE(pending_idp_subject, '')
		FROM admin_sessions WHERE token_hash = $1`
	var (
		s           admin.Session
		id, adminID string
		stepUpAt    sql.NullTime
		elevRole    string
		elevUntil   sql.NullTime
	)
	err := r.db.QueryRowContext(ctx, q, tokenHash).Scan(
		&id, &adminID, &s.TokenHash, &s.MFAVerified, &s.CreatedAt, &s.ExpiresAt, &s.LastSeenAt, &s.IP, &s.UserAgent, &s.AuthMethod, &stepUpAt,
		&elevRole, &elevUntil, &s.PendingIdPIssuer, &s.PendingIdPSubject,
	)
	s.ElevatedRole = admin.AdminRole(elevRole)
	if elevUntil.Valid {
		u := elevUntil.Time
		s.ElevatedUntil = &u
	}
	if stepUpAt.Valid {
		at := stepUpAt.Time
		s.StepUpAt = &at
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, admin.ErrSessionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get admin session: %w", err)
	}
	if s.ID, err = shared.IDFromString(id); err != nil {
		return nil, fmt.Errorf("get admin session: %w", err)
	}
	if s.AdminID, err = shared.IDFromString(adminID); err != nil {
		return nil, fmt.Errorf("get admin session: %w", err)
	}
	return &s, nil
}

// MarkSessionStepUp records a step-up confirmation on a verified session. A
// pending (not yet verified) session is never marked.
func (r *AdminConsoleRepository) MarkSessionStepUp(ctx context.Context, id shared.ID, at time.Time) error {
	res, err := r.db.ExecContext(ctx,
		// A confirmation bound to a target gives way to any later one.
		`UPDATE admin_sessions SET step_up_at = $2,
		        fresh_step_up_at = CASE WHEN fresh_step_up_target IS NULL THEN fresh_step_up_at END,
		        fresh_step_up_action = CASE WHEN fresh_step_up_target IS NULL THEN fresh_step_up_action END,
		        fresh_step_up_target = NULL
		  WHERE id = $1 AND mfa_verified`, id.String(), at)
	if err != nil {
		return fmt.Errorf("mark admin session step-up: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return admin.ErrSessionNotFound
	}
	return nil
}

// MarkSessionFreshStepUp records a security-key confirmation given for one
// action on a verified session, in place of an earlier one.
func (r *AdminConsoleRepository) MarkSessionFreshStepUp(ctx context.Context, id shared.ID, action, target string, at time.Time) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE admin_sessions SET fresh_step_up_at = $2, fresh_step_up_action = $3, fresh_step_up_target = NULLIF($4, '')
		  WHERE id = $1 AND mfa_verified`, id.String(), at, action, target)
	if err != nil {
		return fmt.Errorf("mark admin session fresh step-up: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return admin.ErrSessionNotFound
	}
	return nil
}

// ConsumeSessionFreshStepUp clears the session's fresh confirmation when it
// pays for action on target (admin.FreshMarkPays) and was given no earlier than
// notBefore. The stored target is compared in constant time; the update repeats
// what was read, so two concurrent requests cannot both spend the confirmation.
// A request it does not pay for changes nothing: otherwise a caller who cannot
// use the confirmation could still destroy it. bound reports a confirmation
// given with an unlock.
func (r *AdminConsoleRepository) ConsumeSessionFreshStepUp(ctx context.Context, id shared.ID, action, target string, notBefore time.Time) (bool, bool, error) {
	var storedAction, stored sql.NullString
	err := r.db.QueryRowContext(ctx,
		`SELECT fresh_step_up_action, fresh_step_up_target FROM admin_sessions
		  WHERE id = $1 AND mfa_verified AND fresh_step_up_action IN ($2, $3) AND fresh_step_up_at >= $4`,
		id.String(), action, admin.UnlockMarkAction(action), notBefore).Scan(&storedAction, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("read admin session fresh step-up: %w", err)
	}
	if !admin.FreshMarkPays(action, storedAction.String, stored.String, target) {
		return false, false, nil
	}
	res, err := r.db.ExecContext(ctx,
		`UPDATE admin_sessions SET fresh_step_up_at = NULL, fresh_step_up_action = NULL, fresh_step_up_target = NULL
		  WHERE id = $1 AND mfa_verified AND fresh_step_up_action = $2 AND fresh_step_up_at >= $3
		    AND fresh_step_up_target IS NOT DISTINCT FROM $4`, id.String(), storedAction.String, notBefore, stored)
	if err != nil {
		return false, false, fmt.Errorf("consume admin session fresh step-up: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, false, fmt.Errorf("consume admin session fresh step-up: %w", err)
	}
	return n == 1, n == 1 && storedAction.String == admin.UnlockMarkAction(action), nil
}

// SetSessionElevation sets or ends (empty role) a verified session's
// time-boxed elevation. The same statement stores confirm, or removes an
// earlier fresh confirmation when there is none.
func (r *AdminConsoleRepository) SetSessionElevation(ctx context.Context, id shared.ID, role admin.AdminRole, until *time.Time, reason string, confirm *admin.StepUpConfirmation) error {
	var roleV, reasonV, action, target, at any
	var untilV *time.Time
	if role != "" {
		roleV, untilV, reasonV = string(role), until, reason
		if confirm != nil {
			action, target, at = admin.UnlockMarkAction(confirm.Action), admin.BoundStepUpTarget(confirm.Target, confirm.NonceHash), confirm.At
		}
	}
	res, err := r.db.ExecContext(ctx, `UPDATE admin_sessions SET elevated_role = $2, elevated_until = $3, elevation_reason = $4,
		       fresh_step_up_action = $5, fresh_step_up_target = $6, fresh_step_up_at = $7
		WHERE id = $1 AND mfa_verified`, id.String(), roleV, untilV, reasonV, action, target, at)
	if err != nil {
		return fmt.Errorf("set admin session elevation: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return admin.ErrSessionNotFound
	}
	return nil
}

// TouchSession records that a session was just used.
func (r *AdminConsoleRepository) TouchSession(ctx context.Context, id shared.ID, at time.Time) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE admin_sessions SET last_seen_at = $2 WHERE id = $1`, id.String(), at); err != nil {
		return fmt.Errorf("touch admin session: %w", err)
	}
	return nil
}

// DeleteSession ends one session.
func (r *AdminConsoleRepository) DeleteSession(ctx context.Context, id shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id = $1`, id.String()); err != nil {
		return fmt.Errorf("delete admin session: %w", err)
	}
	return nil
}

// DeleteSessionsForAdmin ends every session of one admin.
func (r *AdminConsoleRepository) DeleteSessionsForAdmin(ctx context.Context, adminID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = $1`, adminID.String()); err != nil {
		return fmt.Errorf("delete admin sessions: %w", err)
	}
	return nil
}

// DeleteExpiredSessions removes sessions past their absolute expiry.
func (r *AdminConsoleRepository) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	res, err := r.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at < $1`, now)
	if err != nil {
		return 0, fmt.Errorf("delete expired admin sessions: %w", err)
	}
	return res.RowsAffected()
}

// EndOldestVerifiedSessions keeps the newest `keep` verified sessions of the
// admin (by creation time, id as tie-break) and deletes the others.
func (r *AdminConsoleRepository) EndOldestVerifiedSessions(ctx context.Context, adminID shared.ID, keep int) (int64, error) {
	if keep < 0 {
		keep = 0
	}
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM admin_sessions
		WHERE id IN (
			SELECT id FROM admin_sessions
			WHERE admin_id = $1 AND mfa_verified
			ORDER BY created_at DESC, id DESC
			OFFSET $2
		)`, adminID.String(), keep)
	if err != nil {
		return 0, fmt.Errorf("end oldest admin sessions: %w", err)
	}
	return res.RowsAffected()
}

// DeletePasswordSessionsExceptBreakGlass ends every password-authenticated
// session (verified or pending) of a non-break-glass administrator.
func (r *AdminConsoleRepository) DeletePasswordSessionsExceptBreakGlass(ctx context.Context) (int64, error) {
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM admin_sessions s
		USING admin_users a
		WHERE s.admin_id = a.id AND s.auth_method = 'password' AND NOT a.is_break_glass`)
	if err != nil {
		return 0, fmt.Errorf("delete password admin sessions: %w", err)
	}
	return res.RowsAffected()
}
