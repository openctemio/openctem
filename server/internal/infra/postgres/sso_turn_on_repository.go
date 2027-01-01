package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// SSOTurnOnRepository turns an organization's sign-in drafts into connections
// (docs/specs/organization-sign-in-own-provider.md).
type SSOTurnOnRepository struct {
	db *DB
	// setupKey is the platform_settings key of the switch a turn-on obeys.
	setupKey string
}

// NewSSOTurnOnRepository creates the repository.
func NewSSOTurnOnRepository(db *DB) *SSOTurnOnRepository {
	return &SSOTurnOnRepository{db: db, setupKey: organizationsetup.SettingKey}
}

// ReadSetupFrom reads the platform switch from another key. Tests use it: the
// packages of a test run share one database, and one of them turns the real
// switch off.
func (r *SSOTurnOnRepository) ReadSetupFrom(key string) *SSOTurnOnRepository {
	r.setupKey = key
	return r
}

var _ ssodraft.TurnOnStore = (*SSOTurnOnRepository)(nil)

// Facts reads the organization's draft and what surrounds it.
func (r *SSOTurnOnRepository) Facts(ctx context.Context, tenantID, draftID shared.ID) (*ssodraft.Facts, error) {
	d, err := scanSSODraft(r.db.QueryRowContext(ctx,
		`SELECT `+ssoDraftColumns+` FROM tenant_sso_drafts WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), draftID.String()))
	if err != nil {
		return nil, err
	}
	return turnOnFacts(ctx, r.db, d)
}

// TurnOn writes the draft as the organization's connection and removes the
// draft. It locks the organization first, as every write that changes its
// connections does, then the draft, then the owner's membership, then the
// platform switch for owners' setup: a turn-off by the platform, a change of
// the owner's role and a switch-off happen wholly before or after.
// organizationsetup.ErrSetByPlatform when the switch is off.
func (r *SSOTurnOnRepository) TurnOn(ctx context.Context, t ssodraft.TurnOn) (*ssodraft.TurnedOn, error) {
	var out *ssodraft.TurnedOn
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		tenant := t.TenantID.String()
		return keepLastConnection(ctx, tx, tenant, unlessLocked(ctx, tx, tenant, func() error {
			var err error
			out, err = turnOnDraft(ctx, tx, r.setupKey, t)
			return err
		}))
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func turnOnDraft(ctx context.Context, tx *sql.Tx, setupKey string, t ssodraft.TurnOn) (*ssodraft.TurnedOn, error) {
	d, err := scanSSODraft(tx.QueryRowContext(ctx,
		`SELECT `+ssoDraftColumns+` FROM tenant_sso_drafts WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
		t.TenantID.String(), t.DraftID.String()))
	if err != nil {
		return nil, err
	}
	if err := holdActiveOwner(ctx, tx, t.TenantID, t.ActorID); err != nil {
		return nil, err
	}
	if err := holdOwnerSetup(ctx, tx, setupKey); err != nil {
		return nil, err
	}
	facts, err := turnOnFacts(ctx, tx, d)
	if err != nil {
		return nil, err
	}
	review, err := t.Check(ctx, facts)
	if err != nil {
		return nil, err
	}
	out := &ssodraft.TurnedOn{Facts: *facts, Review: review}
	if facts.Replaces == nil {
		out.Created = true
		out.ConnectionID, err = insertDraftConnection(ctx, tx, d, t.ActorID, len(review.NewPeopleDomains) > 0)
	} else {
		out.ConnectionID, out.WasOff = facts.Replaces.ID, !facts.Replaces.On
		err = replaceDraftConnection(ctx, tx, d, facts.Replaces.ID)
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tenant_sso_drafts WHERE tenant_id = $1 AND id = $2`,
		t.TenantID.String(), t.DraftID.String()); err != nil {
		return nil, fmt.Errorf("remove the turned on sign-in draft: %w", err)
	}
	return out, nil
}

// holdOwnerSetup makes sure, until tx ends, that the platform lets owners set
// sign-in up: organizationsetup.ErrSetByPlatform otherwise. A stored value is
// held against a change. While nothing is stored owners may, and the table is
// held against writes, so a switch-off cannot appear before tx ends.
func holdOwnerSetup(ctx context.Context, tx *sql.Tx, key string) error {
	const read = `SELECT value FROM platform_settings WHERE key = $1 FOR SHARE`
	var value []byte
	err := tx.QueryRowContext(ctx, read, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `LOCK TABLE platform_settings IN SHARE MODE`); err != nil {
			return fmt.Errorf("hold the platform settings: %w", err)
		}
		// A write that was not committed yet is visible now.
		err = tx.QueryRowContext(ctx, read, key).Scan(&value)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
	}
	if err != nil {
		return fmt.Errorf("read whether owners may set sign-in up: %w", err)
	}
	return organizationsetup.CheckStored(value)
}

// insertDraftConnection creates the connection with the values a new one has.
// A Google connection lets in the Workspace of the test and nothing typed. It
// admits new people by itself only when the owner was told it would.
func insertDraftConnection(ctx context.Context, tx *sql.Tx, d *ssodraft.Draft, actor shared.ID, admitsNew bool) (shared.ID, error) {
	id := shared.NewID()
	ip := identityprovider.New(id.String(), d.TenantID.String(), d.Provider, d.Provider.Label(), d.ClientID, d.SecretEncrypted)
	ip.SetCreatedBy(actor.String())
	ip.SetAutoProvision(admitsNew)
	ip.SetClientSecretExpiresOn(d.SecretExpiresOn)
	if d.Provider == identityprovider.ProviderEntraID {
		ip.SetTenantIdentifier(d.DirectoryID)
	} else {
		ip.SetAllowedDomains([]string{d.Test.WorkspaceDomain})
	}
	if err := createIdentityProvider(ctx, tx, ip); err != nil {
		return id, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE tenant_identity_providers SET set_up_by_organization_at = NOW() WHERE tenant_id = $1 AND id = $2`,
		d.TenantID.String(), id.String()); err != nil {
		return id, fmt.Errorf("note who set the connection up: %w", err)
	}
	return id, nil
}

// replaceDraftConnection changes the credentials of the connection and turns it
// on. Who it lets in and under which name stays.
func replaceDraftConnection(ctx context.Context, tx *sql.Tx, d *ssodraft.Draft, id shared.ID) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE tenant_identity_providers
		   SET client_id = $3, client_secret_encrypted = $4, client_secret_expires_on = $5,
		       client_secret_notice_days = NULL, is_active = TRUE, set_up_by_organization_at = NOW(),
		       updated_at = NOW()
		 WHERE tenant_id = $1 AND id = $2`,
		d.TenantID.String(), id.String(), d.ClientID, d.SecretEncrypted, nullTime(d.SecretExpiresOn)); err != nil {
		return fmt.Errorf("change the sign-in connection: %w", err)
	}
	return nil
}

// turnOnFacts reads what an owner is shown about d, on exec.
func turnOnFacts(ctx context.Context, exec executor, d *ssodraft.Draft) (*ssodraft.Facts, error) {
	f := &ssodraft.Facts{Draft: d}
	tenant := d.TenantID.String()
	if err := exec.QueryRowContext(ctx, `
		SELECT COALESCE((settings -> 'security' ->> 'sso_enforced')::boolean, FALSE),
		       (SELECT COUNT(*) FROM tenant_members m WHERE m.tenant_id = t.id AND m.status = 'active'),
		       (SELECT COUNT(*) FROM tenant_identity_providers p WHERE p.tenant_id = t.id)
		         + (SELECT COUNT(*) FROM saml_providers s WHERE s.tenant_id = t.id)
		  FROM tenants t WHERE t.id = $1`, tenant).Scan(&f.SSORequired, &f.Members, &f.Connections); err != nil {
		return nil, fmt.Errorf("read the organization of a sign-in draft: %w", err)
	}
	var err error
	if f.PreparedByName, f.PreparedByRole, err = memberNameAndRole(ctx, exec, d.TenantID, d.PreparedBy); err != nil {
		return nil, err
	}
	if d.Test != nil {
		if f.TestedByName, f.TestedByRole, err = memberNameAndRole(ctx, exec, d.TenantID, d.Test.By); err != nil {
			return nil, err
		}
	}
	if f.Replaces, err = replacedConnection(ctx, exec, d); err != nil {
		return nil, err
	}
	target := sql.NullString{}
	if f.Replaces != nil {
		target = sql.NullString{String: f.Replaces.ID.String(), Valid: true}
	}
	if err := exec.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM sso_pending_changes
		        WHERE tenant_id = $1 AND status = 'pending' AND expires_at > NOW()
		          AND ((kind = 'idp_create' AND payload ->> 'provider' = $2)
		               OR (kind = 'idp_update' AND target_id = $3::uuid)))`,
		tenant, string(d.Provider), target).Scan(&f.ChangeWaiting); err != nil {
		return nil, fmt.Errorf("read the waiting changes of a sign-in draft: %w", err)
	}
	if f.Owners, err = activeOwners(ctx, exec, d.TenantID); err != nil {
		return nil, err
	}
	return f, nil
}

// activeOwners lists who isActiveOwner answers true for.
func activeOwners(ctx context.Context, exec executor, tenantID shared.ID) ([]ssodraft.Owner, error) {
	rows, err := exec.QueryContext(ctx, `
		SELECT u.id, u.email
		  FROM tenant_members m
		  JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		  JOIN users u ON u.id = m.user_id
		 WHERE m.tenant_id = $1 AND m.status = 'active' AND ver.role = 'owner' AND u.status = 'active'`,
		tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list the owners for a sign-in draft: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ssodraft.Owner
	for rows.Next() {
		var id, email string
		if err := rows.Scan(&id, &email); err != nil {
			return nil, fmt.Errorf("list the owners for a sign-in draft: %w", err)
		}
		parsed, err := shared.IDFromString(id)
		if err != nil {
			return nil, fmt.Errorf("list the owners for a sign-in draft: %w", err)
		}
		out = append(out, ssodraft.Owner{ID: parsed, Email: email})
	}
	return out, rows.Err()
}

// memberNameAndRole is empty for somebody who is not an active member.
func memberNameAndRole(ctx context.Context, exec executor, tenantID, userID shared.ID) (name, role string, err error) {
	if userID.IsZero() {
		return "", "", nil
	}
	err = exec.QueryRowContext(ctx, `
		SELECT u.name, ver.role
		  FROM tenant_members m
		  JOIN users u ON u.id = m.user_id
		  JOIN v_user_effective_role ver ON ver.tenant_id = m.tenant_id AND ver.user_id = m.user_id
		 WHERE m.tenant_id = $1 AND m.user_id = $2 AND m.status = 'active'`,
		tenantID.String(), userID.String()).Scan(&name, rolekey.Into(&role))
	name = safetext.Name(name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("read a member of a sign-in draft: %w", err)
	}
	return name, role, nil
}

// replacedConnection is nil when the organization has no connection for the
// provider of d.
func replacedConnection(ctx context.Context, exec executor, d *ssodraft.Draft) (*ssodraft.Replaced, error) {
	var (
		c       ssodraft.Replaced
		id      string
		domains pq.StringArray
	)
	err := exec.QueryRowContext(ctx, `
		SELECT id, client_id, COALESCE(tenant_identifier, ''), allowed_domains, COALESCE(auto_provision, false),
		       COALESCE(default_role, ''),
		       COALESCE(is_active, false)
		  FROM tenant_identity_providers WHERE tenant_id = $1 AND provider = $2`,
		d.TenantID.String(), string(d.Provider)).Scan(&id, &c.ClientID, &c.DirectoryID, &domains,
		&c.AutoProvision, rolekey.Into(&c.Role), &c.On)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the connection of a sign-in draft: %w", err)
	}
	if c.ID, err = shared.IDFromString(id); err != nil {
		return nil, fmt.Errorf("read the connection of a sign-in draft: %w", err)
	}
	c.Domains = domains
	return &c, nil
}
