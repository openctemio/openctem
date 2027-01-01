package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
)

// SSOLockRepository stops sign-in connections and keeps the lock that goes with
// it (docs/specs/organization-sign-in-emergency-off.md).
type SSOLockRepository struct {
	db *DB
}

// NewSSOLockRepository creates the repository.
func NewSSOLockRepository(db *DB) *SSOLockRepository {
	return &SSOLockRepository{db: db}
}

// signInGateSQL names the lock that orders turning a connection off against
// the sign-ins through it: a sign-in holds it shared while it checks that the
// connection is on and writes its session, turning off holds it alone.
const signInGateSQL = `hashtextextended('sso-connection:' || $1::text, 0)`

// noConnectionSQL is true for a row of sessions that names none of its
// organization's connections: it does not say which one, or that one was removed.
const noConnectionSQL = `NOT EXISTS (SELECT 1 FROM tenant_identity_providers p
	                 WHERE p.tenant_id = sessions.idp_tenant_id AND p.id = sessions.idp_connection_id)
	AND NOT EXISTS (SELECT 1 FROM saml_providers p
	                 WHERE p.tenant_id = sessions.idp_tenant_id AND p.id = sessions.idp_connection_id)`

// noConnectionOnSQL is true for a row of sessions that names none of its
// organization's connections that is on.
const noConnectionOnSQL = `NOT EXISTS (SELECT 1 FROM tenant_identity_providers p
	                 WHERE p.tenant_id = sessions.idp_tenant_id AND p.id = sessions.idp_connection_id AND p.is_active)
	AND NOT EXISTS (SELECT 1 FROM saml_providers p
	                 WHERE p.tenant_id = sessions.idp_tenant_id AND p.id = sessions.idp_connection_id AND p.enabled)`

// endsWithConnectionSQL selects the open sessions that end with connection $2 of
// organization $1 (NULL: with none in particular): its own, those that name no
// connection there is, and, when the organization is locked ($3), those of every
// connection that is off.
const endsWithConnectionSQL = `idp_tenant_id = $1 AND status = 'active'
	AND (idp_connection_id = $2::uuid OR (` + noConnectionSQL + `) OR ($3::boolean AND ` + noConnectionOnSQL + `))`

// outlivedConnectionSQL is true for a row of sessions that an organization's
// sign-on started, when that organization is locked and the session does not name
// one of its connections that is on.
const outlivedConnectionSQL = `EXISTS (SELECT 1 FROM tenant_sso_locks l WHERE l.tenant_id = sessions.idp_tenant_id)
	AND ` + noConnectionOnSQL

// connectionsOnSQL lists the connections of organization $1 that are on.
const connectionsOnSQL = `SELECT p.id FROM tenant_identity_providers p WHERE p.tenant_id = $1 AND p.is_active
	UNION ALL SELECT p.id FROM saml_providers p WHERE p.tenant_id = $1 AND p.enabled`

// Connection returns one connection of the organization;
// identityprovider.ErrNotFound when it has none with that id.
func (r *SSOLockRepository) Connection(ctx context.Context, tenantID shared.ID, connectionID string) (ssolock.Connection, error) {
	return connectionOf(ctx, r.db, tenantID, connectionID)
}

func connectionOf(ctx context.Context, exec executor, tenantID shared.ID, connectionID string) (ssolock.Connection, error) {
	var c ssolock.Connection
	id, err := shared.IDFromString(connectionID)
	if err != nil {
		return c, identityprovider.ErrNotFound
	}
	err = exec.QueryRowContext(ctx, `
		SELECT provider::text, display_name::text, COALESCE(is_active, false)
		  FROM tenant_identity_providers WHERE tenant_id = $1 AND id = $2
		UNION ALL
		SELECT $3::text, '', enabled FROM saml_providers WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String(), ssolock.ProviderSAML).Scan(&c.Provider, &c.Name, &c.On)
	if errors.Is(err, sql.ErrNoRows) {
		return c, identityprovider.ErrNotFound
	}
	if err != nil {
		return c, fmt.Errorf("read sign-in connection: %w", err)
	}
	return c, nil
}

// SignedInThrough counts the people TurnOff would sign out now, with the lock or
// without it.
func (r *SSOLockRepository) SignedInThrough(ctx context.Context, tenantID shared.ID, connectionID string, lock bool) (int, error) {
	id, err := shared.IDFromString(connectionID)
	if err != nil {
		return 0, identityprovider.ErrNotFound
	}
	var n int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT user_id) FROM sessions WHERE `+endsWithConnectionSQL+` AND expires_at > NOW()`,
		tenantID.String(), id.String(), lock).Scan(&n); err != nil {
		return 0, fmt.Errorf("count sessions of a sign-in connection: %w", err)
	}
	return n, nil
}

// TurnOff stops the connection, ends the sessions it started with their
// refresh tokens, closes its changes that wait for an owner, and locks the
// organization when asked, all or nothing. The
// rule that keeps the last connection of an organization that requires single
// sign-on does not apply: this is for when that connection is the danger.
func (r *SSOLockRepository) TurnOff(ctx context.Context, in ssolock.TurnOff) (ssolock.TurnedOff, error) {
	id, err := shared.IDFromString(in.ConnectionID)
	if err != nil {
		return ssolock.TurnedOff{}, identityprovider.ErrNotFound
	}
	var out ssolock.TurnedOff
	err = r.db.Transaction(ctx, func(tx *sql.Tx) error {
		var err error
		if out.ChangesClosed, err = closeWaitingChanges(ctx, tx, in.TenantID.String(), id.String(), ssochange.ClosedTurnedOff); err != nil {
			return err
		}
		if err := holdOrganization(ctx, tx, in.TenantID); err != nil {
			return err
		}
		if err := voidDraftTests(ctx, tx, in.TenantID); err != nil {
			return err
		}
		if out.Connection, err = connectionOf(ctx, tx, in.TenantID, in.ConnectionID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(`+signInGateSQL+`)`, id.String()); err != nil {
			return fmt.Errorf("wait for sign-ins through the connection: %w", err)
		}
		stop := `UPDATE tenant_identity_providers SET is_active = false WHERE tenant_id = $1 AND id = $2`
		if out.Provider == ssolock.ProviderSAML {
			stop = `UPDATE saml_providers SET enabled = false, updated_at = NOW() WHERE tenant_id = $1 AND id = $2`
		}
		if _, err := tx.ExecContext(ctx, stop, in.TenantID.String(), id.String()); err != nil {
			return fmt.Errorf("stop sign-in connection: %w", err)
		}
		out.On = false
		if in.Lock {
			// Locked again: what was turned on since the first lock stays known.
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO tenant_sso_locks (tenant_id, reason, locked_by, locked_at, connections_on)
				VALUES ($1, $2, $3, $4, ARRAY(`+connectionsOnSQL+`))
				ON CONFLICT (tenant_id) DO UPDATE
				   SET reason = EXCLUDED.reason, locked_by = EXCLUDED.locked_by, locked_at = EXCLUDED.locked_at`,
				in.TenantID.String(), in.Reason, in.By.String(), in.At); err != nil {
				return fmt.Errorf("lock sign-in connections: %w", err)
			}
		}
		// This one no longer counts as on, so that turning it on is seen.
		res, err := tx.ExecContext(ctx, `
			UPDATE tenant_sso_locks SET connections_on = array_remove(connections_on, $2::uuid) WHERE tenant_id = $1`,
			in.TenantID.String(), id.String())
		if err != nil {
			return fmt.Errorf("note the stopped connection in the lock: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("note the stopped connection in the lock: %w", err)
		}
		out.Locked = n > 0
		out.Sessions, err = endSessionsOf(ctx, tx, in.TenantID, id, out.Locked)
		return err
	})
	if err != nil {
		return ssolock.TurnedOff{}, err
	}
	return out, nil
}

// holdOrganization takes the same first lock as every other write of a connection
// (keepLastConnection), so none of them passes the lock check while tx is under
// way. shared.ErrNotFound when there is no such organization.
func holdOrganization(ctx context.Context, tx *sql.Tx, tenantID shared.ID) error {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM tenants WHERE id = $1 FOR NO KEY UPDATE`, tenantID.String()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("organization: %w", shared.ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("hold organization for its sign-in lock: %w", err)
	}
	return nil
}

// voidDraftTests moves every sign-in draft of the organization to its next
// revision and drops its passed test: nothing tested before the platform stopped
// sign-in is turned on after it.
func voidDraftTests(ctx context.Context, tx *sql.Tx, tenantID shared.ID) error {
	if _, err := tx.ExecContext(ctx, `UPDATE tenant_sso_drafts SET revision = revision + 1, `+ssoDraftDropTest+`
		 WHERE tenant_id = $1`, tenantID.String()); err != nil {
		return fmt.Errorf("void sign-in draft tests: %w", err)
	}
	return nil
}

// Lock locks an organization that has no connection that is on, and ends the open
// sessions of its sign-on. ssolock.ErrConnectionOn while one is on,
// ssolock.ErrLocked when it is locked already.
func (r *SSOLockRepository) Lock(ctx context.Context, in ssolock.LockRequest) ([]ssolock.Session, error) {
	var ended []ssolock.Session
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := holdOrganization(ctx, tx, in.TenantID); err != nil {
			return err
		}
		if err := voidDraftTests(ctx, tx, in.TenantID); err != nil {
			return err
		}
		var on bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (`+connectionsOnSQL+`)`, in.TenantID.String()).Scan(&on); err != nil {
			return fmt.Errorf("read sign-in connections: %w", err)
		}
		if on {
			return ssolock.ErrConnectionOn
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO tenant_sso_locks (tenant_id, reason, locked_by, locked_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO NOTHING`, in.TenantID.String(), in.Reason, in.By.String(), in.At)
		if err != nil {
			return fmt.Errorf("lock sign-in connections: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("lock sign-in connections: %w", err)
		}
		if n == 0 {
			return ssolock.ErrLocked
		}
		ended, err = endSessionsOf(ctx, tx, in.TenantID, shared.ID{}, true)
		return err
	})
	if err != nil {
		return nil, err
	}
	return ended, nil
}

// endSessionsOf revokes the sessions that end with the connection (none in
// particular when it is zero) and their refresh tokens.
func endSessionsOf(ctx context.Context, tx *sql.Tx, tenantID, connectionID shared.ID, locked bool) ([]ssolock.Session, error) {
	rows, err := tx.QueryContext(ctx, `
		WITH ended AS (
			UPDATE sessions SET status = 'revoked', updated_at = NOW()
			 WHERE `+endsWithConnectionSQL+`
			RETURNING id, user_id
		), tokens AS (
			UPDATE refresh_tokens t SET revoked_at = NOW()
			  FROM ended e WHERE t.session_id = e.id AND t.revoked_at IS NULL
		)
		SELECT id, user_id FROM ended`, tenantID.String(), nullIDValue(connectionID), locked)
	if err != nil {
		return nil, fmt.Errorf("end sessions of a sign-in connection: %w", err)
	}
	defer rows.Close()
	var ended []ssolock.Session
	for rows.Next() {
		var s ssolock.Session
		if err := rows.Scan(&s.ID, &s.UserID); err != nil {
			return nil, fmt.Errorf("scan ended session: %w", err)
		}
		ended = append(ended, s)
	}
	return ended, rows.Err()
}

// Unlock removes the lock that was set at seen; false when there was none, and
// ssolock.ErrLockChanged when it is another one. It turns nothing on. The sessions
// that did not work because of the lock end with it, or they would work again.
func (r *SSOLockRepository) Unlock(ctx context.Context, tenantID shared.ID, seen time.Time) (bool, error) {
	var had bool
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		// Behind anything that is locking it now, which is then seen here.
		if err := holdOrganization(ctx, tx, tenantID); err != nil {
			return err
		}
		var at time.Time
		err := tx.QueryRowContext(ctx, `SELECT locked_at FROM tenant_sso_locks WHERE tenant_id = $1`, tenantID.String()).Scan(&at)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read sign-in lock: %w", err)
		}
		if !at.Equal(seen) {
			return ssolock.ErrLockChanged
		}
		if _, err := tx.ExecContext(ctx, `
			WITH ended AS (
				UPDATE sessions SET status = 'revoked', updated_at = NOW()
				 WHERE idp_tenant_id = $1 AND status = 'active' AND `+outlivedConnectionSQL+`
				RETURNING id
			)
			UPDATE refresh_tokens t SET revoked_at = NOW()
			  FROM ended e WHERE t.session_id = e.id AND t.revoked_at IS NULL`, tenantID.String()); err != nil {
			return fmt.Errorf("end sessions that outlived their connection: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tenant_sso_locks WHERE tenant_id = $1`, tenantID.String()); err != nil {
			return fmt.Errorf("unlock sign-in connections: %w", err)
		}
		had = true
		return nil
	})
	return had, err
}

// Get returns the organization's lock, nil when it is not locked.
func (r *SSOLockRepository) Get(ctx context.Context, tenantID shared.ID) (*ssolock.Lock, error) {
	l := ssolock.Lock{TenantID: tenantID}
	var by string
	err := r.db.QueryRowContext(ctx, `SELECT reason, locked_by, locked_at FROM tenant_sso_locks WHERE tenant_id = $1`,
		tenantID.String()).Scan(&l.Reason, &by, &l.LockedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // no lock is not an error
	}
	if err != nil {
		return nil, fmt.Errorf("read sign-in lock: %w", err)
	}
	if l.LockedBy, err = shared.IDFromString(by); err != nil {
		return nil, fmt.Errorf("parse sign-in lock: %w", err)
	}
	return &l, nil
}

// Locked reports whether the sign-in of the organization is locked.
func (r *SSOLockRepository) Locked(ctx context.Context, tenantID shared.ID) (bool, error) {
	return signInLocked(ctx, r.db, tenantID.String())
}

// TurnedOnSince lists the connections of a locked organization that are on and
// were not when it was locked. None when it is not locked.
func (r *SSOLockRepository) TurnedOnSince(ctx context.Context, tenantID shared.ID) ([]ssolock.Connection, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT p.provider::text, p.display_name::text
		  FROM tenant_identity_providers p JOIN tenant_sso_locks l ON l.tenant_id = p.tenant_id
		 WHERE p.tenant_id = $1 AND p.is_active AND p.id <> ALL (l.connections_on)
		UNION ALL
		SELECT $2::text, ''
		  FROM saml_providers p JOIN tenant_sso_locks l ON l.tenant_id = p.tenant_id
		 WHERE p.tenant_id = $1 AND p.enabled AND p.id <> ALL (l.connections_on)`,
		tenantID.String(), ssolock.ProviderSAML)
	if err != nil {
		return nil, fmt.Errorf("list connections turned on since the lock: %w", err)
	}
	defer rows.Close()
	var out []ssolock.Connection
	for rows.Next() {
		c := ssolock.Connection{On: true}
		if err := rows.Scan(&c.Provider, &c.Name); err != nil {
			return nil, fmt.Errorf("scan connection turned on since the lock: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func signInLocked(ctx context.Context, exec executor, tenantID string) (bool, error) {
	var locked bool
	if err := exec.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_sso_locks WHERE tenant_id = $1)`, tenantID).Scan(&locked); err != nil {
		return false, fmt.Errorf("read sign-in lock: %w", err)
	}
	return locked, nil
}

// unlessLocked is write, refused with ssolock.ErrLocked while the sign-in of the
// organization is locked. Use it inside keepLastConnection, which holds the
// organization's row, so a lock set meanwhile is seen.
func unlessLocked(ctx context.Context, tx *sql.Tx, tenantID string, write func() error) func() error {
	return func() error {
		locked, err := signInLocked(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if locked {
			return ssolock.ErrLocked
		}
		return write()
	}
}

// endContinued ends the session that s replaces, with its refresh tokens, or
// returns session.ErrSessionRevoked when it is over already. A session that does not
// say its connection has no gate to wait at (holdConnectionOn), so this holds the
// organization until tx ends: turning a connection off is then before it, and ended
// the session, or after it, and ends s.
func endContinued(ctx context.Context, tx *sql.Tx, s *session.Session) error {
	if _, err := tx.ExecContext(ctx, `SELECT id FROM tenants WHERE id = $1 FOR SHARE`, s.IDPTenantID().String()); err != nil {
		return fmt.Errorf("hold organization of a continued session: %w", err)
	}
	var id string
	err := tx.QueryRowContext(ctx, `
		UPDATE sessions SET status = 'revoked', updated_at = NOW()
		 WHERE id = $1 AND status = 'active' AND NOT (`+outlivedConnectionSQL+`) RETURNING id`, s.Continues().String()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return session.ErrSessionRevoked
	}
	if err != nil {
		return fmt.Errorf("end the continued session: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = NOW() WHERE session_id = $1 AND revoked_at IS NULL`, id); err != nil {
		return fmt.Errorf("end the refresh tokens of the continued session: %w", err)
	}
	return nil
}

// holdConnectionOn makes sure, until tx ends, that the connection which started
// s is on: session.ErrConnectionOff when it was turned off or removed.
func holdConnectionOn(ctx context.Context, tx *sql.Tx, s *session.Session) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(`+signInGateSQL+`)`, s.IDPConnectionID().String()); err != nil {
		return fmt.Errorf("hold sign-in connection: %w", err)
	}
	c, err := connectionOf(ctx, tx, s.IDPTenantID(), s.IDPConnectionID().String())
	if errors.Is(err, identityprovider.ErrNotFound) || (err == nil && !c.On) {
		return session.ErrConnectionOff
	}
	return err
}
