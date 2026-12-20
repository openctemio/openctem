package auth

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/config"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// --- fakes (embed the interface; override only what these tests touch) ---

type fakeIPRepo struct {
	identityproviderdom.Repository
	byProvider map[identityproviderdom.Provider]*identityproviderdom.IdentityProvider
	active     []*identityproviderdom.IdentityProvider
}

func (f *fakeIPRepo) GetByTenantAndProvider(_ context.Context, _ string, p identityproviderdom.Provider) (*identityproviderdom.IdentityProvider, error) {
	if ip, ok := f.byProvider[p]; ok {
		return ip, nil
	}
	return nil, identityproviderdom.ErrNotFound
}

func (f *fakeIPRepo) ListActiveByTenant(_ context.Context, _ string) ([]*identityproviderdom.IdentityProvider, error) {
	return f.active, nil
}

type fakeTenantRepo struct {
	tenantdom.Repository
	t *tenantdom.Tenant
}

func (f *fakeTenantRepo) GetBySlug(_ context.Context, _ string) (*tenantdom.Tenant, error) {
	return f.t, nil
}

// identityEncryptor treats stored "ciphertext" as plaintext, so DB-path tests
// can assert the secret flows through without real crypto.
type identityEncryptor struct{}

func (identityEncryptor) EncryptString(s string) (string, error) { return s, nil }
func (identityEncryptor) DecryptString(s string) (string, error) { return s, nil }

// An organization signs in only through identity providers of its own:
// there is no platform-wide fallback provider.

const testEntraDirectory = "99999999-8888-7777-6666-555555555555"

func newSSOForTest(ipRepo *fakeIPRepo) *SSOService {
	t, _ := tenantdom.NewTenant("Acme", "acme", "00000000-0000-0000-0000-000000000001")
	return &SSOService{
		ipRepo:     ipRepo,
		tenantRepo: &fakeTenantRepo{t: t},
		encryptor:  identityEncryptor{},
		authConfig: config.AuthConfig{AllowedRedirectURIs: []string{"https://app.example.com"}},
		logger:     logger.NewNop(),
	}
}

// tenantEntraProvider is an organization's own Entra ID provider, pinned to
// its directory.
func tenantEntraProvider() *identityproviderdom.IdentityProvider {
	ip := identityproviderdom.New("ip-1", "tid", identityproviderdom.ProviderEntraID, "Tenant Entra", "tenant-client-id", "tenant-secret")
	ip.SetTenantIdentifier(testEntraDirectory)
	return ip
}

func entraRepo() *fakeIPRepo {
	return &fakeIPRepo{byProvider: map[identityproviderdom.Provider]*identityproviderdom.IdentityProvider{
		identityproviderdom.ProviderEntraID: tenantEntraProvider(),
	}}
}

func TestResolveProvider_NoProviderOfItsOwn_NotFound(t *testing.T) {
	svc := newSSOForTest(&fakeIPRepo{byProvider: map[identityproviderdom.Provider]*identityproviderdom.IdentityProvider{}})
	if _, err := svc.resolveProvider(context.Background(), "tid", "acme", identityproviderdom.ProviderEntraID); !errors.Is(err, ErrSSOProviderNotFound) {
		t.Fatalf("want ErrSSOProviderNotFound, got %v", err)
	}
}

func TestResolveProvider_TenantConfig(t *testing.T) {
	rp, err := newSSOForTest(entraRepo()).resolveProvider(context.Background(), "tid", "acme", identityproviderdom.ProviderEntraID)
	if err != nil {
		t.Fatalf("resolveProvider: %v", err)
	}
	if rp.source != "tenant" || rp.clientID != "tenant-client-id" || rp.clientSecret != "tenant-secret" {
		t.Fatalf("expected the organization's own provider, got %+v", rp)
	}
}

func TestGenerateAuthorizeURL_UsesTenantProvider(t *testing.T) {
	res, err := newSSOForTest(entraRepo()).GenerateAuthorizeURL(context.Background(), SSOAuthorizeInput{
		OrgSlug:     "acme",
		Provider:    "entra_id",
		RedirectURI: "https://app.example.com/sso/callback",
	})
	if err != nil {
		t.Fatalf("GenerateAuthorizeURL: %v", err)
	}
	if !strings.Contains(res.AuthorizationURL, "login.microsoftonline.com/"+testEntraDirectory+"/oauth2/v2.0/authorize") ||
		!strings.Contains(res.AuthorizationURL, "client_id=tenant-client-id") {
		t.Fatalf("authorize URL should use the organization's provider: %s", res.AuthorizationURL)
	}
}

func TestGetProvidersForTenant_NoneOfItsOwn_Empty(t *testing.T) {
	got, err := newSSOForTest(&fakeIPRepo{active: nil}).GetProvidersForTenant(context.Background(), "acme")
	if err != nil {
		t.Fatalf("GetProvidersForTenant: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("an organization without a provider has no SSO button, got %+v", got)
	}
}

func TestGetProvidersForTenant_ListsOwnUsableProviders(t *testing.T) {
	noDir := identityproviderdom.New("ip-2", "tid", identityproviderdom.ProviderEntraID, "No directory", "c", "s")
	got, err := newSSOForTest(&fakeIPRepo{active: []*identityproviderdom.IdentityProvider{tenantEntraProvider(), noDir}}).
		GetProvidersForTenant(context.Background(), "acme")
	if err != nil {
		t.Fatalf("GetProvidersForTenant: %v", err)
	}
	if len(got) != 1 || got[0].ID != "ip-1" {
		t.Fatalf("want only the usable provider of its own, got %+v", got)
	}
}
