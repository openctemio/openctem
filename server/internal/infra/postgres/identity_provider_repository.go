package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
)

// IdentityProviderRepository implements identityprovider.Repository.
type IdentityProviderRepository struct {
	db *DB
}

// NewIdentityProviderRepository creates a new repository.
func NewIdentityProviderRepository(db *DB) *IdentityProviderRepository {
	return &IdentityProviderRepository{db: db}
}

var (
	_ identityprovider.Repository        = (*IdentityProviderRepository)(nil)
	_ identityprovider.SecretExpiryStore = (*IdentityProviderRepository)(nil)
)

const ipSelectFields = `
	id, tenant_id, provider, display_name, client_id, client_secret_encrypted,
	issuer_url, tenant_identifier, scopes, allowed_domains,
	auto_provision, default_role, COALESCE(is_active, false) AS is_active, metadata,
	created_at, updated_at, created_by, client_secret_expires_on
`

// Create saves a new connection. It refuses with ssolock.ErrLocked while the
// organization's sign-in is locked, as Update does.
func (r *IdentityProviderRepository) Create(ctx context.Context, ip *identityprovider.IdentityProvider) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		return keepLastConnection(ctx, tx, ip.TenantID(), unlessLocked(ctx, tx, ip.TenantID(), func() error {
			return createIdentityProvider(ctx, tx, ip)
		}))
	})
}

// createIdentityProvider is Create on any executor (see upsertSAMLProvider).
func createIdentityProvider(ctx context.Context, exec executor, ip *identityprovider.IdentityProvider) error {
	metadataJSON, err := json.Marshal(ip.Metadata())
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}

	query := `
		INSERT INTO tenant_identity_providers (
			id, tenant_id, provider, display_name, client_id, client_secret_encrypted,
			issuer_url, tenant_identifier, scopes, allowed_domains,
			auto_provision, default_role, is_active, metadata, created_by, client_secret_expires_on
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
	`

	_, err = exec.ExecContext(ctx, query,
		ip.ID(), ip.TenantID(), string(ip.Provider()), ip.DisplayName(),
		ip.ClientID(), ip.ClientSecretEncrypted(),
		nullString(ip.IssuerURL()), nullString(ip.TenantIdentifier()),
		pq.Array(ip.Scopes()), pq.Array(ip.AllowedDomains()),
		ip.AutoProvision(), ip.DefaultRole(), ip.IsActive(),
		metadataJSON, nullString(ip.CreatedBy()), ip.ClientSecretExpiresOn(),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return identityprovider.ErrAlreadyExists
		}
		return fmt.Errorf("create identity provider: %w", err)
	}
	return nil
}

func (r *IdentityProviderRepository) GetByID(ctx context.Context, tenantID, id string) (*identityprovider.IdentityProvider, error) {
	query := fmt.Sprintf("SELECT %s FROM tenant_identity_providers WHERE id = $1 AND tenant_id = $2", ipSelectFields)
	row := r.db.QueryRowContext(ctx, query, id, tenantID)
	return r.scanIP(row)
}

func (r *IdentityProviderRepository) GetByTenantAndProvider(ctx context.Context, tenantID string, provider identityprovider.Provider) (*identityprovider.IdentityProvider, error) {
	query := fmt.Sprintf("SELECT %s FROM tenant_identity_providers WHERE tenant_id = $1 AND provider = $2", ipSelectFields)
	row := r.db.QueryRowContext(ctx, query, tenantID, string(provider))
	return r.scanIP(row)
}

// Update saves ip. A connection that the change does not turn on or off
// (ActiveChanged) stays as it is stored, and ip then says so: it may have been
// turned off since ip was read. It refuses with ErrLastConnection to stop the last working
// connection while the organization requires single sign-on.
func (r *IdentityProviderRepository) Update(ctx context.Context, ip *identityprovider.IdentityProvider) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		return keepLastConnection(ctx, tx, ip.TenantID(), unlessLocked(ctx, tx, ip.TenantID(), func() error {
			return updateIdentityProvider(ctx, tx, ip)
		}))
	})
}

// updateIdentityProvider is Update on any executor (see upsertSAMLProvider).
func updateIdentityProvider(ctx context.Context, exec executor, ip *identityprovider.IdentityProvider) error {
	metadataJSON, err := json.Marshal(ip.Metadata())
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}

	query := `
		UPDATE tenant_identity_providers SET
			display_name = $2, client_id = $3, client_secret_encrypted = $4,
			issuer_url = $5, tenant_identifier = $6, scopes = $7, allowed_domains = $8,
			auto_provision = $9, default_role = $10,
			is_active = CASE WHEN $15::boolean THEN $11 ELSE is_active END, metadata = $12,
			client_secret_expires_on = $14,
			set_up_by_organization_at = NULL,
			client_secret_notice_days = CASE
				WHEN client_secret_encrypted IS DISTINCT FROM $4 OR client_secret_expires_on IS DISTINCT FROM $14::date THEN NULL
				ELSE client_secret_notice_days END
		WHERE id = $1 AND tenant_id = $13
		RETURNING COALESCE(is_active, false)
	`

	var active bool
	err = exec.QueryRowContext(ctx, query,
		ip.ID(), ip.DisplayName(), ip.ClientID(), ip.ClientSecretEncrypted(),
		nullString(ip.IssuerURL()), nullString(ip.TenantIdentifier()),
		pq.Array(ip.Scopes()), pq.Array(ip.AllowedDomains()),
		ip.AutoProvision(), ip.DefaultRole(), ip.IsActive(),
		metadataJSON, ip.TenantID(), ip.ClientSecretExpiresOn(), ip.ActiveChanged(),
	).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return identityprovider.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("update identity provider: %w", err)
	}
	ip.RestoreActive(active)
	return nil
}

// Delete removes the provider and closes its changes that wait for an owner. It
// refuses the last working connection as Update does.
func (r *IdentityProviderRepository) Delete(ctx context.Context, tenantID, id string) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if _, err := closeWaitingChanges(ctx, tx, tenantID, id, ssochange.ClosedRemoved); err != nil {
			return err
		}
		return keepLastConnection(ctx, tx, tenantID, func() error { return deleteIdentityProvider(ctx, tx, tenantID, id) })
	})
}

func deleteIdentityProvider(ctx context.Context, exec executor, tenantID, id string) error {
	result, err := exec.ExecContext(ctx, "DELETE FROM tenant_identity_providers WHERE id = $1 AND tenant_id = $2", id, tenantID)
	if err != nil {
		return fmt.Errorf("delete identity provider: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return identityprovider.ErrNotFound
	}
	return nil
}

func (r *IdentityProviderRepository) ListByTenant(ctx context.Context, tenantID string) ([]*identityprovider.IdentityProvider, error) {
	query := fmt.Sprintf("SELECT %s FROM tenant_identity_providers WHERE tenant_id = $1 ORDER BY created_at ASC", ipSelectFields)
	return r.queryIPs(ctx, query, tenantID)
}

func (r *IdentityProviderRepository) ListActiveByTenant(ctx context.Context, tenantID string) ([]*identityprovider.IdentityProvider, error) {
	query := fmt.Sprintf("SELECT %s FROM tenant_identity_providers WHERE tenant_id = $1 AND is_active = true ORDER BY created_at ASC", ipSelectFields)
	return r.queryIPs(ctx, query, tenantID)
}

// ListActiveByProvider returns every active identity provider of the given type
// across ALL tenants. This is an intentional cross-tenant lookup used only to
// resolve which configured providers (and thus which client_ids / JWKS) could
// have issued an inbound OIDC logout_token, whose `iss` is not tenant-scoped.
// It returns provider configuration, never tenant data, and is only reachable
// from the rate-limited public back-channel-logout endpoint.
func (r *IdentityProviderRepository) ListActiveByProvider(ctx context.Context, provider identityprovider.Provider) ([]*identityprovider.IdentityProvider, error) {
	query := fmt.Sprintf("SELECT %s FROM tenant_identity_providers WHERE provider = $1 AND is_active = true ORDER BY created_at ASC", ipSelectFields)
	return r.queryIPs(ctx, query, string(provider))
}

func (r *IdentityProviderRepository) queryIPs(ctx context.Context, query string, args ...any) ([]*identityprovider.IdentityProvider, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query identity providers: %w", err)
	}
	defer rows.Close()

	var result []*identityprovider.IdentityProvider
	for rows.Next() {
		ip, err := r.scanIPRow(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, ip)
	}
	return result, rows.Err()
}

func (r *IdentityProviderRepository) scanIP(row *sql.Row) (*identityprovider.IdentityProvider, error) {
	var (
		id, tenantID, provider, displayName, clientID, clientSecretEnc string
		issuerURL, tenantIdentifier, createdBy                         sql.NullString
		scopes, allowedDomains                                         pq.StringArray
		autoProvision, isActive                                        bool
		defaultRole                                                    string
		metadataJSON                                                   []byte
		createdAt, updatedAt, secretExpiresOn                          sql.NullTime
	)

	err := scanNullAsZero(row,
		&id, &tenantID, &provider, &displayName, &clientID, &clientSecretEnc,
		&issuerURL, &tenantIdentifier, &scopes, &allowedDomains,
		&autoProvision, rolekey.Into(&defaultRole), &isActive, &metadataJSON,
		&createdAt, &updatedAt, &createdBy, &secretExpiresOn,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, identityprovider.ErrNotFound
		}
		return nil, fmt.Errorf("scan identity provider: %w", err)
	}

	return r.reconstruct(
		id, tenantID, provider, displayName, clientID, clientSecretEnc,
		issuerURL.String, tenantIdentifier.String,
		[]string(scopes), []string(allowedDomains),
		autoProvision, defaultRole, isActive, metadataJSON,
		createdAt.Time, updatedAt.Time, createdBy.String, secretExpiresOn,
	), nil
}

func (r *IdentityProviderRepository) scanIPRow(rows *sql.Rows) (*identityprovider.IdentityProvider, error) {
	var (
		id, tenantID, provider, displayName, clientID, clientSecretEnc string
		issuerURL, tenantIdentifier, createdBy                         sql.NullString
		scopes, allowedDomains                                         pq.StringArray
		autoProvision, isActive                                        bool
		defaultRole                                                    string
		metadataJSON                                                   []byte
		createdAt, updatedAt, secretExpiresOn                          sql.NullTime
	)

	err := scanNullAsZero(rows,
		&id, &tenantID, &provider, &displayName, &clientID, &clientSecretEnc,
		&issuerURL, &tenantIdentifier, &scopes, &allowedDomains,
		&autoProvision, rolekey.Into(&defaultRole), &isActive, &metadataJSON,
		&createdAt, &updatedAt, &createdBy, &secretExpiresOn,
	)
	if err != nil {
		return nil, fmt.Errorf("scan identity provider row: %w", err)
	}

	return r.reconstruct(
		id, tenantID, provider, displayName, clientID, clientSecretEnc,
		issuerURL.String, tenantIdentifier.String,
		[]string(scopes), []string(allowedDomains),
		autoProvision, defaultRole, isActive, metadataJSON,
		createdAt.Time, updatedAt.Time, createdBy.String, secretExpiresOn,
	), nil
}

func (r *IdentityProviderRepository) reconstruct(
	id, tenantID, provider, displayName, clientID, clientSecretEnc string,
	issuerURL, tenantIdentifier string,
	scopes, allowedDomains []string,
	autoProvision bool, defaultRole string, isActive bool,
	metadataJSON []byte,
	createdAt, updatedAt time.Time,
	createdBy string,
	secretExpiresOn sql.NullTime,
) *identityprovider.IdentityProvider {
	var metadata map[string]any
	if len(metadataJSON) > 0 {
		_ = json.Unmarshal(metadataJSON, &metadata)
	}

	ip := identityprovider.Reconstruct(
		id, tenantID,
		identityprovider.Provider(provider),
		displayName, clientID, clientSecretEnc,
		issuerURL, tenantIdentifier,
		scopes, allowedDomains,
		autoProvision, defaultRole, isActive,
		metadata, createdAt, updatedAt, createdBy,
	)
	if secretExpiresOn.Valid {
		// Reading a row is not a change: the update time stays.
		ip.RestoreClientSecretExpiresOn(secretExpiresOn.Time)
	}
	return ip
}

// ListExpiringSecrets implements identityprovider.SecretExpiryStore: a system
// job across organizations.
func (r *IdentityProviderRepository) ListExpiringSecrets(ctx context.Context, until time.Time, afterID string, limit int) ([]identityprovider.SecretExpiryRecord, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, tenant_id, provider, display_name, client_secret_expires_on, client_secret_notice_days
		  FROM tenant_identity_providers
		 WHERE is_active AND client_secret_expires_on <= $1::date AND ($2 = '' OR id > NULLIF($2, '')::uuid)
		 ORDER BY id
		 LIMIT $3`, until, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("list expiring client secrets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []identityprovider.SecretExpiryRecord
	for rows.Next() {
		var (
			rec      identityprovider.SecretExpiryRecord
			provider string
			notice   sql.NullInt32
		)
		if err := rows.Scan(&rec.ID, &rec.TenantID, &provider, &rec.Name, &rec.ExpiresOn, &notice); err != nil {
			return nil, fmt.Errorf("scan expiring client secret: %w", err)
		}
		rec.Provider = identityprovider.Provider(provider)
		if notice.Valid {
			d := int(notice.Int32)
			rec.NoticeDays = &d
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SetSecretExpiryNotice records the tightest notice sent for the provider's
// current secret and date.
func (r *IdentityProviderRepository) SetSecretExpiryNotice(ctx context.Context, tenantID, id string, days int) error {
	if _, err := r.db.ExecContext(ctx,
		`UPDATE tenant_identity_providers SET client_secret_notice_days = $3 WHERE tenant_id = $1 AND id = $2`,
		tenantID, id, days); err != nil {
		return fmt.Errorf("set client secret notice: %w", err)
	}
	return nil
}
