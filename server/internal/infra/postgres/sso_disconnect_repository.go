package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// SSODisconnectRepository reads an organization's own sign-in connections and
// removes one of them (docs/specs/organization-sign-in-own-provider.md).
type SSODisconnectRepository struct {
	db *DB
	// setupKey is the platform_settings key of the switch a removal obeys.
	setupKey string
}

// NewSSODisconnectRepository creates the repository.
func NewSSODisconnectRepository(db *DB) *SSODisconnectRepository {
	return &SSODisconnectRepository{db: db, setupKey: organizationsetup.SettingKey}
}

// ReadSetupFrom makes a removal read the switch from another key.
func (r *SSODisconnectRepository) ReadSetupFrom(key string) *SSODisconnectRepository {
	r.setupKey = key
	return r
}

// Connections lists the organization's connections, the oldest first. It never
// reads a client secret.
func (r *SSODisconnectRepository) Connections(ctx context.Context, tenantID shared.ID) (identityprovider.OwnConnections, error) {
	var out identityprovider.OwnConnections
	err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE((settings -> 'security' ->> 'sso_enforced')::boolean, FALSE) FROM tenants WHERE id = $1`,
		tenantID.String()).Scan(&out.Required)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, fmt.Errorf("read the sign-in requirement: %w", err)
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, provider::text, display_name::text, COALESCE(tenant_identifier, '')::text, client_id::text,
		       allowed_domains, COALESCE(is_active, false), client_secret_expires_on, set_up_by_organization_at IS NOT NULL, created_at
		  FROM tenant_identity_providers WHERE tenant_id = $1
		UNION ALL
		SELECT id, $2::text, '', '', '', '{}'::text[], enabled, NULL::date, FALSE, created_at
		  FROM saml_providers WHERE tenant_id = $1
		 ORDER BY created_at, id`, tenantID.String(), ssolock.ProviderSAML)
	if err != nil {
		return out, fmt.Errorf("list sign-in connections: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			c                identityprovider.OwnConnection
			id               string
			domains          pq.StringArray
			expires, created sql.NullTime
		)
		if err := rows.Scan(&id, &c.Provider, &c.Name, &c.DirectoryID, &c.ClientID, &domains, &c.On, &expires, &c.ByOrganization, &created); err != nil {
			return out, fmt.Errorf("scan sign-in connection: %w", err)
		}
		c.Name = safetext.Name(c.Name)
		if c.ID, err = shared.IDFromString(id); err != nil {
			return out, fmt.Errorf("parse sign-in connection: %w", err)
		}
		c.Domains = domains
		if expires.Valid {
			c.ClientSecretExpiresOn = &expires.Time
		}
		out.Connections = append(out.Connections, c)
	}
	return out, rows.Err()
}

// EndsSession reports whether removing the connection ends the session.
func (r *SSODisconnectRepository) EndsSession(ctx context.Context, tenantID, connectionID shared.ID, sessionID string) (bool, error) {
	sid, err := shared.IDFromString(sessionID)
	if err != nil {
		return false, nil //nolint:nilerr // no session of that name ends
	}
	locked, err := signInLocked(ctx, r.db, tenantID.String())
	if err != nil {
		return false, err
	}
	var ends bool
	if err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM sessions WHERE `+endsWithConnectionSQL+` AND id = $4)`,
		tenantID.String(), connectionID.String(), locked, sid.String()).Scan(&ends); err != nil {
		return false, fmt.Errorf("read whether the session ends with the connection: %w", err)
	}
	return ends, nil
}

// errCheckOnly rolls back the transaction of Check.
var errCheckOnly = errors.New("check only")

// Check returns what Disconnect would refuse, and changes nothing.
func (r *SSODisconnectRepository) Check(ctx context.Context, d identityprovider.Disconnection) error {
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if _, err := removeOwnConnection(ctx, tx, r.setupKey, d); err != nil {
			return err
		}
		return errCheckOnly
	})
	if errors.Is(err, errCheckOnly) {
		return nil
	}
	return err
}

// Disconnect closes the connection's changes that wait for an owner, removes it
// and ends its sessions with their refresh tokens, all or nothing. The
// identities people used through it stay.
func (r *SSODisconnectRepository) Disconnect(ctx context.Context, d identityprovider.Disconnection) (identityprovider.Disconnected, error) {
	var out identityprovider.Disconnected
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if _, err := closeWaitingChanges(ctx, tx, d.TenantID.String(), d.ConnectionID.String(), ssochange.ClosedRemoved); err != nil {
			return err
		}
		removed, err := removeOwnConnection(ctx, tx, r.setupKey, d)
		if err != nil {
			return err
		}
		out.Provider, out.Name = removed.Provider, safetext.Name(removed.Name)
		locked, err := signInLocked(ctx, tx, d.TenantID.String())
		if err != nil {
			return err
		}
		out.Sessions, err = endSessionsOf(ctx, tx, d.TenantID, d.ConnectionID, locked)
		return err
	})
	if err != nil {
		return identityprovider.Disconnected{}, err
	}
	return out, nil
}

// removeOwnConnection deletes the connection in tx for an active owner of the
// organization. It refuses the last working connection of an organization that
// requires single sign-on (identityprovider.ErrLastConnection), and a
// connection that is on without which no active owner could get in
// (identityprovider.ErrLastWayForOwners). The lock on the organization's
// sign-in does not refuse it: a removal only takes access away. The platform
// switch does, read in tx so that one that went off since the request came
// in wins.
func removeOwnConnection(ctx context.Context, tx *sql.Tx, setupKey string, d identityprovider.Disconnection) (ssolock.Connection, error) {
	var (
		c        ssolock.Connection
		noOwners bool
	)
	err := keepLastConnection(ctx, tx, d.TenantID.String(), func() error {
		if err := holdActiveOwner(ctx, tx, d.TenantID, d.ActorID); err != nil {
			return err
		}
		if err := holdOwnerSetup(ctx, tx, setupKey); err != nil {
			return err
		}
		var err error
		if c, err = connectionOf(ctx, tx, d.TenantID, d.ConnectionID.String()); err != nil {
			return err
		}
		// Sign-ins through it under way are finished or find it gone.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(`+signInGateSQL+`)`, d.ConnectionID.String()); err != nil {
			return fmt.Errorf("wait for sign-ins through the connection: %w", err)
		}
		if c.On {
			if noOwners, err = noOwnerWithout(ctx, tx, d); err != nil {
				return err
			}
		}
		if c.Provider != ssolock.ProviderSAML {
			return deleteIdentityProvider(ctx, tx, d.TenantID.String(), d.ConnectionID.String())
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM saml_providers WHERE tenant_id = $1 AND id = $2`,
			d.TenantID.String(), d.ConnectionID.String()); err != nil {
			return fmt.Errorf("delete saml provider: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM saml_connection_ids WHERE tenant_id = $1`, d.TenantID.String()); err != nil {
			return fmt.Errorf("release the saml connection id: %w", err)
		}
		return nil
	})
	if err != nil {
		return c, err
	}
	if noOwners {
		return c, identityprovider.ErrLastWayForOwners
	}
	return c, nil
}

// noOwnerWithout reports whether no active owner could get in once the
// connection is gone.
func noOwnerWithout(ctx context.Context, tx *sql.Tx, d identityprovider.Disconnection) (bool, error) {
	var (
		found, required                                     bool
		members, through, mayLose, ownersStillIn, ownersAll int
	)
	if err := tx.QueryRowContext(ctx, connectionUsageSQL, d.TenantID.String(), d.ConnectionID.String(),
		d.SocialGoogle, d.SocialMicrosoft, d.SocialGitHub, role.OwnerRoleID.String(), false).
		Scan(&found, &members, &through, &mayLose, &ownersStillIn, &ownersAll, &required); err != nil {
		return false, fmt.Errorf("count the owners who could still get in: %w", err)
	}
	return ownersStillIn == 0, nil
}

// holdActiveOwner makes sure, until tx ends, that userID is an active owner of
// the organization: identityprovider.ErrActorNotOwner otherwise.
func holdActiveOwner(ctx context.Context, tx *sql.Tx, tenantID, userID shared.ID) error {
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM tenant_members WHERE tenant_id = $1 AND user_id = $2 FOR SHARE`,
		tenantID.String(), userID.String()); err != nil {
		return fmt.Errorf("hold the membership of the owner: %w", err)
	}
	owner, err := isActiveOwner(ctx, tx, tenantID, userID)
	if err != nil {
		return err
	}
	if !owner {
		return identityprovider.ErrActorNotOwner
	}
	return nil
}
