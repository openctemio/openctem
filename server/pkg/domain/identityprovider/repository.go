package identityprovider

import (
	"context"
	"time"
)

// Repository defines persistence operations for identity providers.
type Repository interface {
	Create(ctx context.Context, ip *IdentityProvider) error
	GetByID(ctx context.Context, tenantID, id string) (*IdentityProvider, error)
	GetByTenantAndProvider(ctx context.Context, tenantID string, provider Provider) (*IdentityProvider, error)
	Update(ctx context.Context, ip *IdentityProvider) error
	Delete(ctx context.Context, tenantID, id string) error
	ListByTenant(ctx context.Context, tenantID string) ([]*IdentityProvider, error)
	ListActiveByTenant(ctx context.Context, tenantID string) ([]*IdentityProvider, error)
	// ListActiveByProvider returns every active provider of a given type across
	// all tenants. Intentional cross-tenant lookup used to resolve an inbound
	// OIDC logout_token's issuer to the configured providers (client_id/JWKS)
	// that could have signed it. Returns provider config only, never tenant data.
	ListActiveByProvider(ctx context.Context, provider Provider) ([]*IdentityProvider, error)
}

// SecretExpiryRecord is one active provider whose client secret expires soon
// or has expired. NoticeDays is the tightest notice already sent (nil: none).
type SecretExpiryRecord struct {
	ID         string
	TenantID   string
	Provider   Provider
	Name       string
	ExpiresOn  time.Time
	NoticeDays *int
}

// SecretExpiryStore is the secret-expiry sweep's view of the store. It reads
// across organizations (a system job); every write names its tenant.
// ListExpiringSecrets returns up to limit active providers whose secret
// expires on or before until, by id after afterID ("" starts at the first).
type SecretExpiryStore interface {
	ListExpiringSecrets(ctx context.Context, until time.Time, afterID string, limit int) ([]SecretExpiryRecord, error)
	SetSecretExpiryNotice(ctx context.Context, tenantID, id string, days int) error
}
