package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	sessionColumnsToStatus = `id, user_id, access_token_hash, ip_address, user_agent,
	device_fingerprint, expires_at, last_activity_at, `
	sessionColumnsFromMethod = `, auth_method,
	idp_issuer, idp_sid, idp_sub, idp_tenant_id, created_at, updated_at, mfa_evidence, own_factor_at, idp_connection_id`
	sessionColumns = sessionColumnsToStatus + `status` + sessionColumnsFromMethod
)

// SessionRepository implements session.Repository using PostgreSQL.
type SessionRepository struct {
	db *sql.DB
}

// NewSessionRepository creates a new PostgreSQL session repository.
func NewSessionRepository(db *sql.DB) *SessionRepository {
	return &SessionRepository{db: db}
}

// Create creates a new session. A session that names the sign-in connection it
// came through is written only while that connection is on, or refused with
// session.ErrConnectionOff: turning the connection off at the same moment
// either ends the session or prevents it. A session that continues another ends that
// one (endContinued).
func (r *SessionRepository) Create(ctx context.Context, s *session.Session) error {
	if s.IDPConnectionID().IsZero() && s.Continues().IsZero() {
		return insertSession(ctx, r.db, s)
	}
	return (&DB{DB: r.db}).Transaction(ctx, func(tx *sql.Tx) error {
		if !s.Continues().IsZero() {
			if err := endContinued(ctx, tx, s); err != nil {
				return err
			}
		}
		if !s.IDPConnectionID().IsZero() {
			if err := holdConnectionOn(ctx, tx, s); err != nil {
				return err
			}
		}
		return insertSession(ctx, tx, s)
	})
}

func insertSession(ctx context.Context, exec executor, s *session.Session) error {
	query := `
		INSERT INTO sessions (
			id, user_id, access_token_hash, ip_address, user_agent,
			device_fingerprint, expires_at, last_activity_at, status, auth_method,
			idp_issuer, idp_sid, idp_sub, idp_tenant_id, created_at, updated_at, mfa_evidence, own_factor_at,
			idp_connection_id
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)`

	_, err := exec.ExecContext(ctx, query,
		s.ID().String(),
		s.UserID().String(),
		s.AccessTokenHash(),
		nullString(s.IPAddress()),
		nullString(s.UserAgent()),
		nullString(s.DeviceFingerprint()),
		s.ExpiresAt(),
		s.LastActivityAt(),
		s.Status().String(),
		s.AuthMethod().String(),
		nullString(s.IDPIssuer()),
		nullString(s.IDPSID()),
		nullString(s.IDPSub()),
		nullIDValue(s.IDPTenantID()),
		s.CreatedAt(),
		s.UpdatedAt(),
		s.MFAEvidence(),
		sql.NullTime{Time: s.OwnFactorAt(), Valid: !s.OwnFactorAt().IsZero()},
		nullIDValue(s.IDPConnectionID()),
	)
	if err != nil {
		return err
	}

	return nil
}

// sessionCheckedColumns is sessionColumns with the status that counts: a session of
// an organization's sign-on is over while the organization is locked, unless it
// names a connection that is on. Turning a connection off ends its sessions itself;
// this stops one that an API instance of an older version opened or revived.
const sessionCheckedColumns = sessionColumnsToStatus +
	`CASE WHEN status = 'active' AND ` + outlivedConnectionSQL + ` THEN 'revoked' ELSE status END` + sessionColumnsFromMethod

// GetByID retrieves a session by its ID. Every renewal of access reads it here.
//
//getbyid:unsafe - Sessions carry their own user binding; tenant scope resolved via the session's claims.
func (r *SessionRepository) GetByID(ctx context.Context, id shared.ID) (*session.Session, error) {
	query := `SELECT ` + sessionCheckedColumns + ` FROM sessions WHERE id = $1`

	row := r.db.QueryRowContext(ctx, query, id.String())
	return r.scanSession(row)
}

// GetByAccessTokenHash retrieves a session by access token hash.
func (r *SessionRepository) GetByAccessTokenHash(ctx context.Context, hash string) (*session.Session, error) {
	query := `SELECT ` + sessionColumns + ` FROM sessions WHERE access_token_hash = $1`

	row := r.db.QueryRowContext(ctx, query, hash)
	return r.scanSession(row)
}

// GetActiveByUserID retrieves all active sessions for a user, and those that only
// the lock of an organization ended (sessionCheckedColumns): they may still have an
// access token to cut off, and say themselves that they are over.
func (r *SessionRepository) GetActiveByUserID(ctx context.Context, userID shared.ID) ([]*session.Session, error) {
	query := `SELECT ` + sessionCheckedColumns + ` FROM sessions
		WHERE user_id = $1 AND status = 'active' AND expires_at > NOW()
		ORDER BY last_activity_at DESC`

	rows, err := r.db.QueryContext(ctx, query, userID.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []*session.Session
	for rows.Next() {
		s, err := r.scanSessionFromRows(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return sessions, nil
}

// Update updates an existing session. One that was ended meanwhile stays ended:
// saving the activity of a copy read before that is ErrSessionNotFound.
func (r *SessionRepository) Update(ctx context.Context, s *session.Session) error {
	query := `
		UPDATE sessions SET
			access_token_hash = $2,
			ip_address = $3,
			user_agent = $4,
			device_fingerprint = $5,
			expires_at = $6,
			last_activity_at = $7,
			status = $8,
			updated_at = $9
		WHERE id = $1 AND (status = 'active' OR NOT $10::boolean)`

	result, err := r.db.ExecContext(ctx, query,
		s.ID().String(),
		s.AccessTokenHash(),
		nullString(s.IPAddress()),
		nullString(s.UserAgent()),
		nullString(s.DeviceFingerprint()),
		s.ExpiresAt(),
		s.LastActivityAt(),
		s.Status().String(),
		s.UpdatedAt(),
		s.Status() == session.StatusActive,
	)
	if err != nil {
		return err
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rowsAffected == 0 {
		return session.ErrSessionNotFound
	}

	return nil
}

// Delete deletes a session.
func (r *SessionRepository) Delete(ctx context.Context, id shared.ID) error {
	query := `DELETE FROM sessions WHERE id = $1`

	result, err := r.db.ExecContext(ctx, query, id.String())
	if err != nil {
		return err
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if rowsAffected == 0 {
		return session.ErrSessionNotFound
	}

	return nil
}

// RevokeAllByUserID revokes all sessions for a user.
func (r *SessionRepository) RevokeAllByUserID(ctx context.Context, userID shared.ID) error {
	query := `
		UPDATE sessions
		SET status = 'revoked', updated_at = NOW()
		WHERE user_id = $1 AND status = 'active'`

	_, err := r.db.ExecContext(ctx, query, userID.String())
	return err
}

// RevokeAllByUserIDExcept revokes all sessions for a user except the specified session.
func (r *SessionRepository) RevokeAllByUserIDExcept(ctx context.Context, userID shared.ID, exceptSessionID shared.ID) error {
	query := `
		UPDATE sessions
		SET status = 'revoked', updated_at = NOW()
		WHERE user_id = $1 AND status = 'active' AND id != $2`

	_, err := r.db.ExecContext(ctx, query, userID.String(), exceptSessionID.String())
	return err
}

// CountActiveByUserID counts active sessions for a user.
func (r *SessionRepository) CountActiveByUserID(ctx context.Context, userID shared.ID) (int, error) {
	query := `
		SELECT COUNT(*) FROM sessions
		WHERE user_id = $1 AND status = 'active' AND expires_at > NOW()`

	var count int
	err := r.db.QueryRowContext(ctx, query, userID.String()).Scan(&count)
	if err != nil {
		return 0, err
	}

	return count, nil
}

// GetOldestActiveByUserID retrieves the oldest active session for a user.
func (r *SessionRepository) GetOldestActiveByUserID(ctx context.Context, userID shared.ID) (*session.Session, error) {
	query := `SELECT ` + sessionColumns + ` FROM sessions
		WHERE user_id = $1 AND status = 'active' AND expires_at > NOW()
		ORDER BY created_at ASC
		LIMIT 1`

	row := r.db.QueryRowContext(ctx, query, userID.String())
	s, err := r.scanSession(row)
	if err != nil {
		if errors.Is(err, session.ErrSessionNotFound) {
			return nil, nil // No active sessions
		}
		return nil, err
	}
	return s, nil
}

// GetActiveByIDPSID returns active sessions bound to the given IdP (issuer) and
// session id (sid). Always issuer-scoped so a logout_token from one provider can
// never match another provider's sessions (OIDC Back-Channel Logout 1.0).
func (r *SessionRepository) GetActiveByIDPSID(ctx context.Context, issuer, sid string) ([]*session.Session, error) {
	if issuer == "" || sid == "" {
		return nil, nil
	}
	query := `SELECT ` + sessionColumns + ` FROM sessions
		WHERE idp_issuer = $1 AND idp_sid = $2 AND status = 'active'`
	return r.querySessions(ctx, query, issuer, sid)
}

// GetActiveByIDPSub returns active sessions bound to the given IdP (issuer) and
// subject (sub). Issuer-scoped. Used when a logout_token carries only `sub`
// (log the user out of every session for that provider).
func (r *SessionRepository) GetActiveByIDPSub(ctx context.Context, issuer, sub string) ([]*session.Session, error) {
	if issuer == "" || sub == "" {
		return nil, nil
	}
	query := `SELECT ` + sessionColumns + ` FROM sessions
		WHERE idp_issuer = $1 AND idp_sub = $2 AND status = 'active'`
	return r.querySessions(ctx, query, issuer, sub)
}

// querySessions runs a session SELECT and scans all rows.
func (r *SessionRepository) querySessions(ctx context.Context, query string, args ...any) ([]*session.Session, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []*session.Session
	for rows.Next() {
		s, err := r.scanSessionFromRows(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sessions, nil
}

// DeleteExpired deletes all expired sessions.
func (r *SessionRepository) DeleteExpired(ctx context.Context) (int64, error) {
	query := `DELETE FROM sessions WHERE expires_at < NOW() OR status IN ('expired', 'revoked')`

	result, err := r.db.ExecContext(ctx, query)
	if err != nil {
		return 0, err
	}

	return result.RowsAffected()
}

// scanSession scans a single row into a Session.
func (r *SessionRepository) scanSession(row *sql.Row) (*session.Session, error) {
	var fields sessionScanFields
	err := row.Scan(
		&fields.id,
		&fields.userID,
		&fields.accessTokenHash,
		&fields.ipAddress,
		&fields.userAgent,
		&fields.deviceFingerprint,
		&fields.expiresAt,
		&fields.lastActivityAt,
		&fields.status,
		&fields.authMethod,
		&fields.idpIssuer,
		&fields.idpSID,
		&fields.idpSub,
		&fields.idpTenantID,
		&fields.createdAt,
		&fields.updatedAt,
		&fields.mfaEvidence,
		&fields.ownFactorAt,
		&fields.idpConnectionID,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, session.ErrSessionNotFound
		}
		return nil, err
	}

	return r.reconstructSession(fields), nil
}

// scanSessionFromRows scans a row from Rows into a Session.
func (r *SessionRepository) scanSessionFromRows(rows *sql.Rows) (*session.Session, error) {
	var fields sessionScanFields
	err := rows.Scan(
		&fields.id,
		&fields.userID,
		&fields.accessTokenHash,
		&fields.ipAddress,
		&fields.userAgent,
		&fields.deviceFingerprint,
		&fields.expiresAt,
		&fields.lastActivityAt,
		&fields.status,
		&fields.authMethod,
		&fields.idpIssuer,
		&fields.idpSID,
		&fields.idpSub,
		&fields.idpTenantID,
		&fields.createdAt,
		&fields.updatedAt,
		&fields.mfaEvidence,
		&fields.ownFactorAt,
		&fields.idpConnectionID,
	)
	if err != nil {
		return nil, err
	}

	return r.reconstructSession(fields), nil
}

// reconstructSession creates a Session from scanned fields.
func (r *SessionRepository) reconstructSession(f sessionScanFields) *session.Session {
	sess := session.Reconstitute(
		shared.IDFromUUID(f.id),
		shared.IDFromUUID(f.userID),
		f.accessTokenHash,
		nullStringValue(f.ipAddress),
		nullStringValue(f.userAgent),
		nullStringValue(f.deviceFingerprint),
		f.expiresAt,
		f.lastActivityAt,
		session.StatusFromString(f.status),
		session.AuthMethodFromString(f.authMethod),
		nullStringValue(f.idpIssuer),
		nullStringValue(f.idpSID),
		nullStringValue(f.idpSub),
		f.createdAt,
		f.updatedAt,
	)
	if f.idpTenantID.Valid {
		sess.SetIDPTenant(shared.IDFromUUID(f.idpTenantID.UUID))
	}
	if f.idpConnectionID.Valid {
		sess.SetIDPConnection(shared.IDFromUUID(f.idpConnectionID.UUID))
	}
	sess.SetMFAEvidence(f.mfaEvidence)
	sess.SetOwnFactorAt(f.ownFactorAt.Time)
	return sess
}

// sessionScanFields holds scanned fields from database.
type sessionScanFields struct {
	id                uuid.UUID
	userID            uuid.UUID
	accessTokenHash   string
	ipAddress         sql.NullString
	userAgent         sql.NullString
	deviceFingerprint sql.NullString
	expiresAt         time.Time
	lastActivityAt    time.Time
	status            string
	authMethod        string
	idpIssuer         sql.NullString
	idpSID            sql.NullString
	idpSub            sql.NullString
	idpTenantID       uuid.NullUUID
	createdAt         time.Time
	updatedAt         time.Time
	mfaEvidence       bool
	ownFactorAt       sql.NullTime
	idpConnectionID   uuid.NullUUID
}

// MarkStepUp records that userID re-authenticated at `at` inside sessionID
// (step-up, docs/architecture/step-up-reauth.md). Only an active, unexpired
// session that belongs to userID is marked; false means there was none. One that is
// over because its organization is locked is none, here and below.
// Sessions are not tenant-scoped: the session id and its owner are the key.
func (r *SessionRepository) MarkStepUp(ctx context.Context, sessionID, userID shared.ID, at time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE sessions SET step_up_at = $3, updated_at = NOW()
		WHERE id = $1 AND user_id = $2 AND status = 'active' AND expires_at > NOW() AND NOT (`+outlivedConnectionSQL+`)`,
		sessionID.String(), userID.String(), at)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// recentAuthExpr is the moment of the session's latest proof of identity
// (RecentAuthAt).
const recentAuthExpr = `CASE
			WHEN auth_method IN ('sso', 'saml') AND idp_tenant_id IS NOT NULL
				THEN COALESCE(step_up_at, 'epoch'::timestamptz)
			ELSE GREATEST(created_at, COALESCE(step_up_at, created_at))
		END`

// SpendRecentAuth spends the session's latest proof of identity for an
// action that asks every time: it succeeds when that proof was given at or
// after notBefore and was not spent yet, and records it as spent. The proof's
// own timestamp is what is recorded, so the clocks of the API and the
// database never let a proof be spent twice, and a concurrent second spend of
// the same proof finds the row already updated and fails.
func (r *SessionRepository) SpendRecentAuth(ctx context.Context, sessionID, userID shared.ID, notBefore time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE sessions SET step_up_spent_at = `+recentAuthExpr+`
		WHERE id = $1 AND user_id = $2 AND status = 'active' AND expires_at > NOW() AND NOT (`+outlivedConnectionSQL+`)
			AND `+recentAuthExpr+` >= $3
			AND (step_up_spent_at IS NULL OR step_up_spent_at < `+recentAuthExpr+`)`,
		sessionID.String(), userID.String(), notBefore)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// RecentAuthAt returns when userID last proved their identity in sessionID:
// the later of the sign-in that created the session and its last step-up.
// For a session created by an organization's identity provider (auth_method
// sso or saml with idp_tenant_id) the sign-in is the provider's
// authentication, recorded as step_up_at when it was recent; the session's
// creation does not count, since the provider may have signed the user in
// silently. session.ErrSessionNotFound when the session is not an active,
// unexpired session of userID.
func (r *SessionRepository) RecentAuthAt(ctx context.Context, sessionID, userID shared.ID) (time.Time, error) {
	var at time.Time
	err := r.db.QueryRowContext(ctx, `
		SELECT `+recentAuthExpr+`
		FROM sessions
		WHERE id = $1 AND user_id = $2 AND status = 'active' AND expires_at > NOW() AND NOT (`+outlivedConnectionSQL+`)`,
		sessionID.String(), userID.String()).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, session.ErrSessionNotFound
	}
	return at, err
}
