package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
)

// SAMLProviderRepository persists per-tenant SAML SP config.
type SAMLProviderRepository struct {
	db *DB
}

// NewSAMLProviderRepository creates the repository.
func NewSAMLProviderRepository(db *DB) *SAMLProviderRepository {
	return &SAMLProviderRepository{db: db}
}

const samlProviderColumns = `id, tenant_id, idp_entity_id, idp_sso_url, idp_certificate, allowed_domains,
		       default_role, auto_provision, enabled, created_at, updated_at, COALESCE(legacy_path_key, ''),
		       legacy_email_match`

// scanSAMLProvider reads one row of samlProviderColumns.
func scanSAMLProvider(row interface{ Scan(dest ...any) error }) (*samlprovider.SAMLProvider, error) {
	var (
		idStr, tenantStr, entityID, ssoURL, cert, defaultRole, legacy string
		domains                                                       pq.StringArray
		autoProvision, enabled, legacyEmailMatch                      bool
		createdAt, updatedAt                                          sql.NullTime
	)
	err := row.Scan(&idStr, &tenantStr, &entityID, &ssoURL, &cert, &domains, rolekey.Into(&defaultRole), &autoProvision, &enabled,
		&createdAt, &updatedAt, &legacy, &legacyEmailMatch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, samlprovider.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get saml provider: %w", err)
	}
	id, err := shared.IDFromString(idStr)
	if err != nil {
		return nil, fmt.Errorf("parse saml provider id: %w", err)
	}
	tenantID, err := shared.IDFromString(tenantStr)
	if err != nil {
		return nil, fmt.Errorf("parse saml provider tenant: %w", err)
	}
	return samlprovider.Reconstruct(id, tenantID, entityID, ssoURL, cert, []string(domains), defaultRole, autoProvision,
		enabled, createdAt.Time, updatedAt.Time).WithLegacyPathKey(legacy).WithLegacyEmailMatch(legacyEmailMatch), nil
}

func (r *SAMLProviderRepository) GetByTenant(ctx context.Context, tenantID shared.ID) (*samlprovider.SAMLProvider, error) {
	return scanSAMLProvider(r.db.QueryRowContext(ctx,
		`SELECT `+samlProviderColumns+` FROM saml_providers WHERE tenant_id = $1`, tenantID.String()))
}

// GetByIDUnscoped finds a configuration by its connection id, in any tenant.
// Only the public SAML routes use it: their path carries the random
// connection id and no tenant, and the tenant comes from the row.
func (r *SAMLProviderRepository) GetByIDUnscoped(ctx context.Context, id shared.ID) (*samlprovider.SAMLProvider, error) {
	return scanSAMLProvider(r.db.QueryRowContext(ctx,
		`SELECT `+samlProviderColumns+` FROM saml_providers WHERE id = $1`, id.String()))
}

// GetByLegacyPathKey finds the configuration holding a frozen legacy address
// key (set once by migration, never derived from the current slug).
func (r *SAMLProviderRepository) GetByLegacyPathKey(ctx context.Context, key string) (*samlprovider.SAMLProvider, error) {
	if key == "" {
		return nil, samlprovider.ErrNotFound
	}
	return scanSAMLProvider(r.db.QueryRowContext(ctx,
		`SELECT `+samlProviderColumns+` FROM saml_providers WHERE legacy_path_key = $1`, key))
}

// GetReservedConnectionID reads the tenant's reserved SAML connection id
// without creating one (samlprovider.ErrNotFound when none).
func (r *SAMLProviderRepository) GetReservedConnectionID(ctx context.Context, tenantID shared.ID) (shared.ID, error) {
	var idStr string
	err := r.db.QueryRowContext(ctx, `SELECT connection_id FROM saml_connection_ids WHERE tenant_id = $1`,
		tenantID.String()).Scan(&idStr)
	if errors.Is(err, sql.ErrNoRows) {
		return shared.ID{}, samlprovider.ErrNotFound
	}
	if err != nil {
		return shared.ID{}, fmt.Errorf("read saml connection id: %w", err)
	}
	return shared.IDFromString(idStr)
}

// ReserveConnectionID returns the tenant's reserved SAML connection id,
// creating it (random) on first use.
func (r *SAMLProviderRepository) ReserveConnectionID(ctx context.Context, tenantID shared.ID) (shared.ID, error) {
	if _, err := r.db.ExecContext(ctx, `INSERT INTO saml_connection_ids (tenant_id, connection_id)
		VALUES ($1, $2) ON CONFLICT (tenant_id) DO NOTHING`, tenantID.String(), shared.NewID().String()); err != nil {
		return shared.ID{}, fmt.Errorf("reserve saml connection id: %w", err)
	}
	var idStr string
	if err := r.db.QueryRowContext(ctx, `SELECT connection_id FROM saml_connection_ids WHERE tenant_id = $1`,
		tenantID.String()).Scan(&idStr); err != nil {
		return shared.ID{}, fmt.Errorf("read saml connection id: %w", err)
	}
	return shared.IDFromString(idStr)
}

// Upsert inserts or replaces the tenant's SAML config (one per tenant). A change that
// leaves the connection on or off (EnabledUnchanged) keeps what is stored, and p then
// says so: it may have been turned off since it was read. It
// refuses with identityprovider.ErrLastConnection to stop the last working
// connection while the organization requires single sign-on, and with
// ssolock.ErrLocked while its sign-in is locked.
func (r *SAMLProviderRepository) Upsert(ctx context.Context, p *samlprovider.SAMLProvider) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		return keepLastConnection(ctx, tx, p.TenantID().String(), unlessLocked(ctx, tx, p.TenantID().String(), func() error {
			return upsertSAMLProvider(ctx, tx, p)
		}))
	})
}

// upsertSAMLProvider is Upsert on any executor, so an approved pending SSO
// change can write the live config inside its own transaction.
func upsertSAMLProvider(ctx context.Context, exec executor, p *samlprovider.SAMLProvider) error {
	const q = `
		INSERT INTO saml_providers
		    (id, tenant_id, idp_entity_id, idp_sso_url, idp_certificate, allowed_domains, default_role, auto_provision, enabled, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW(), NOW())
		ON CONFLICT (tenant_id) DO UPDATE SET
		    idp_entity_id   = EXCLUDED.idp_entity_id,
		    idp_sso_url     = EXCLUDED.idp_sso_url,
		    idp_certificate = EXCLUDED.idp_certificate,
		    cert_expiry_notice_days = CASE
		        WHEN saml_providers.idp_certificate IS DISTINCT FROM EXCLUDED.idp_certificate THEN NULL
		        ELSE saml_providers.cert_expiry_notice_days END,
		    allowed_domains = EXCLUDED.allowed_domains,
		    default_role    = EXCLUDED.default_role,
		    auto_provision  = EXCLUDED.auto_provision,
		    enabled         = CASE WHEN $10::boolean THEN saml_providers.enabled ELSE EXCLUDED.enabled END,
		    -- Any saved change ends the email rule of an older configuration:
		    -- from then on every assertion needs a stable subject.
		    legacy_email_match = false,
		    updated_at      = NOW()
		RETURNING enabled
	`
	// allowed_domains is NOT NULL DEFAULT '{}'; coerce a nil slice to an empty
	// array so a config with no domain restriction saves cleanly.
	domains := p.AllowedDomains()
	if domains == nil {
		domains = []string{}
	}
	var enabled bool
	err := exec.QueryRowContext(ctx, q,
		p.ID().String(), p.TenantID().String(), p.IDPEntityID(), p.IDPSSOURL(), p.IDPCertificate(),
		pq.Array(domains), p.DefaultRole(), p.AutoProvision(), p.Enabled(), p.EnabledUnchanged(),
	).Scan(&enabled)
	if err != nil {
		return fmt.Errorf("upsert saml provider: %w", err)
	}
	p.SetEnabled(enabled)
	return nil
}

// Delete removes the tenant's configuration and its reserved connection id
// in one transaction, so the address is retired and the next configuration
// gets a new one; a failure leaves both as they were. Its changes that wait for
// an owner are closed. It refuses the last
// working connection as Upsert does.
func (r *SAMLProviderRepository) Delete(ctx context.Context, tenantID shared.ID) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if _, err := closeWaitingChanges(ctx, tx, tenantID.String(), "", ssochange.ClosedRemoved); err != nil {
			return err
		}
		return keepLastConnection(ctx, tx, tenantID.String(), func() error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM saml_providers WHERE tenant_id = $1`, tenantID.String()); err != nil {
				return fmt.Errorf("delete saml provider: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM saml_connection_ids WHERE tenant_id = $1`, tenantID.String()); err != nil {
				return fmt.Errorf("delete saml connection id: %w", err)
			}
			return nil
		})
	})
}

// ListEnabledCertificates returns the IdP certificate of every enabled SAML
// config, for the certificate-expiry sweep (a system job across organizations),
// one page of tenant ids after afterTenantID at a time.
func (r *SAMLProviderRepository) ListEnabledCertificates(ctx context.Context, afterTenantID shared.ID,
	limit int) ([]samlprovider.CertificateRecord, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT tenant_id, idp_certificate, cert_expiry_notice_days
		  FROM saml_providers
		 WHERE enabled AND ($1 = '' OR tenant_id > $1::uuid)
		 ORDER BY tenant_id
		 LIMIT $2`, afterTenantID.StringOrEmpty(), limit)
	if err != nil {
		return nil, fmt.Errorf("list saml certificates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []samlprovider.CertificateRecord
	for rows.Next() {
		var (
			tid    string
			cert   string
			notice sql.NullInt32
		)
		if err := rows.Scan(&tid, &cert, &notice); err != nil {
			return nil, fmt.Errorf("scan saml certificate: %w", err)
		}
		id, err := shared.IDFromString(tid)
		if err != nil {
			return nil, fmt.Errorf("parse saml tenant id: %w", err)
		}
		rec := samlprovider.CertificateRecord{TenantID: id, Certificate: cert}
		if notice.Valid {
			d := int(notice.Int32)
			rec.NoticeDays = &d
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SetCertificateNotice records the tightest expiry notice sent for the
// tenant's current certificate.
func (r *SAMLProviderRepository) SetCertificateNotice(ctx context.Context, tenantID shared.ID, days int) error {
	if _, err := r.db.ExecContext(ctx,
		`UPDATE saml_providers SET cert_expiry_notice_days = $2 WHERE tenant_id = $1`,
		tenantID.String(), days); err != nil {
		return fmt.Errorf("set saml certificate notice: %w", err)
	}
	return nil
}
