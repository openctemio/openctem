package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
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

// endsWithConnectionSQL selects the open sessions that end with connection $2 of
// organization $1: its own, and those that do not say which connection it was.
const endsWithConnectionSQL = `idp_tenant_id = $1 AND status = 'active'
	AND (idp_connection_id = $2 OR idp_connection_id IS NULL)`

// outlivedConnectionSQL is true for a row of sessions that an organization's
// sign-on started, when that organization is locked and the session does not name
// one of its connections that is on.
const outlivedConnectionSQL = `EXISTS (SELECT 1 FROM tenant_sso_locks l WHERE l.tenant_id = sessions.idp_tenant_id)
	AND NOT EXISTS (SELECT 1 FROM tenant_identity_providers p
	                 WHERE p.tenant_id = sessions.idp_tenant_id AND p.id = sessions.idp_connection_id AND p.is_active)
	AND NOT EXISTS (SELECT 1 FROM saml_providers p
	                 WHERE p.tenant_id = sessions.idp_tenant_id AND p.id = sessions.idp_connection_id AND p.enabled)`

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

// SignedInThrough counts the people TurnOff would sign out now.
func (r *SSOLockRepository) SignedInThrough(ctx context.Context, tenantID shared.ID, connectionID string) (int, error) {
	id, err := shared.IDFromString(connectionID)
	if err != nil {
		return 0, identityprovider.ErrNotFound
	}
	var n int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT user_id) FROM sessions WHERE `+endsWithConnectionSQL+` AND expires_at > NOW()`,
		tenantID.String(), id.String()).Scan(&n); err != nil {
		return 0, fmt.Errorf("count sessions of a sign-in connection: %w", err)
	}
	return n, nil
}

// TurnOff stops the connection, ends the sessions it started with their
// refresh tokens, and locks the organization when asked, all or nothing. The
// rule that keeps the last connection of an organization that requires single
// sign-on does not apply: this is for when that connection is the danger.
func (r *SSOLockRepository) TurnOff(ctx context.Context, in ssolock.TurnOff) (ssolock.TurnedOff, error) {
	id, err := shared.IDFromString(in.ConnectionID)
	if err != nil {
		return ssolock.TurnedOff{}, identityprovider.ErrNotFound
	}
	var out ssolock.TurnedOff
	err = r.db.Transaction(ctx, func(tx *sql.Tx) error {
		// The same first lock as every other write of a connection
		// (keepLastConnection), so none of them passes the lock check while
		// this is under way.
		var tenant string
		err := tx.QueryRowContext(ctx, `SELECT id FROM tenants WHERE id = $1 FOR NO KEY UPDATE`, in.TenantID.String()).Scan(&tenant)
		if errors.Is(err, sql.ErrNoRows) {
			return identityprovider.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("lock organization to stop a sign-in connection: %w", err)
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
		if out.Sessions, err = endSessionsOf(ctx, tx, in.TenantID, id); err != nil {
			return err
		}
		if in.Lock {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO tenant_sso_locks (tenant_id, reason, locked_by, locked_at) VALUES ($1, $2, $3, $4)
				ON CONFLICT (tenant_id) DO UPDATE
				   SET reason = EXCLUDED.reason, locked_by = EXCLUDED.locked_by, locked_at = EXCLUDED.locked_at`,
				in.TenantID.String(), in.Reason, in.By.String(), in.At); err != nil {
				return fmt.Errorf("lock sign-in connections: %w", err)
			}
		}
		out.Locked, err = signInLocked(ctx, tx, in.TenantID.String())
		return err
	})
	if err != nil {
		return ssolock.TurnedOff{}, err
	}
	return out, nil
}

// endSessionsOf revokes the sessions that end with the connection and their
// refresh tokens.
func endSessionsOf(ctx context.Context, tx *sql.Tx, tenantID, connectionID shared.ID) ([]ssolock.Session, error) {
	rows, err := tx.QueryContext(ctx, `
		WITH ended AS (
			UPDATE sessions SET status = 'revoked', updated_at = NOW()
			 WHERE `+endsWithConnectionSQL+`
			RETURNING id, user_id
		), tokens AS (
			UPDATE refresh_tokens t SET revoked_at = NOW()
			  FROM ended e WHERE t.session_id = e.id AND t.revoked_at IS NULL
		)
		SELECT id, user_id FROM ended`, tenantID.String(), connectionID.String())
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

// Unlock removes the lock; false when there was none. It turns nothing on. The
// sessions that did not work because of the lock end with it, or they would work
// again.
func (r *SSOLockRepository) Unlock(ctx context.Context, tenantID shared.ID) (bool, error) {
	var had bool
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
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
		res, err := tx.ExecContext(ctx, `DELETE FROM tenant_sso_locks WHERE tenant_id = $1`, tenantID.String())
		if err != nil {
			return fmt.Errorf("unlock sign-in connections: %w", err)
		}
		n, err := res.RowsAffected()
		had = n > 0
		return err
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
