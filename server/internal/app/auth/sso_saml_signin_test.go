package auth

import (
	"context"
	"testing"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// samlSignInFixture: two organizations (acme, other), a fake SAML repo and the
// real SAMLService lookup behind SSOService.
type samlSignInFixture struct {
	svc        *SSOService
	repo       *fakeSAMLRepo
	acme, oth  *tenantdom.Tenant
	tenants    *linkTenants
	lookupHits *int
}

type countingLookup struct {
	inner SAMLConnectionLookup
	hits  *int
}

func (c countingLookup) ActiveSAMLConnection(ctx context.Context, id shared.ID) (string, bool, error) {
	*c.hits++
	return c.inner.ActiveSAMLConnection(ctx, id)
}

func newSAMLSignInFixture(t *testing.T) *samlSignInFixture {
	t.Helper()
	acme, _ := tenantdom.NewTenant("Acme", "acme", shared.NewID().String())
	oth, _ := tenantdom.NewTenant("Other", "other", shared.NewID().String())
	tenants := &linkTenants{bySlug: map[string]*tenantdom.Tenant{"acme": acme, "other": oth}}
	repo := newFakeSAMLRepo()
	hits := 0
	saml := NewSAMLService(repo, tenants, nil, logger.NewNop())
	svc := &SSOService{
		ipRepo:     &fakeIPRepo{},
		tenantRepo: tenants,
		logger:     logger.NewNop(),
	}
	svc.SetSAMLLookup(countingLookup{inner: saml, hits: &hits})
	return &samlSignInFixture{svc: svc, repo: repo, acme: acme, oth: oth, tenants: tenants, lookupHits: &hits}
}

func (f *samlSignInFixture) put(t *testing.T, tn *tenantdom.Tenant, entity, url, cert string, enabled bool) *samldom.SAMLProvider {
	t.Helper()
	p := samldom.New(shared.NewID(), tn.ID(), entity, url, cert)
	p.SetEnabled(enabled)
	f.repo.byTenant[tn.ID()] = p
	return p
}

func TestSAMLSignIn_SAMLOnlyOrgListedWithPathKey(t *testing.T) {
	f := newSAMLSignInFixture(t)
	p := f.put(t, f.acme, "https://idp.example.com/e", "https://idp.example.com/sso", "PEM", true)
	got, err := f.svc.GetProvidersForTenant(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Provider != "saml" || got[0].ID != p.PathKey() {
		t.Fatalf("want one saml provider keyed by the path key, got %+v", got)
	}
	ok, err := f.svc.HasUsableSSOPath(context.Background(), "acme")
	if err != nil || !ok {
		t.Fatalf("a SAML-only organization has a usable SSO path, got %v %v", ok, err)
	}
}

func TestSAMLSignIn_LegacyKeyUsed(t *testing.T) {
	f := newSAMLSignInFixture(t)
	p := f.put(t, f.acme, "e", "https://idp.example.com/sso", "PEM", true)
	p.WithLegacyPathKey("old-key")
	got, _ := f.svc.GetProvidersForTenant(context.Background(), "acme")
	if len(got) != 1 || got[0].ID != "old-key" {
		t.Fatalf("a legacy connection is listed by its frozen key, got %+v", got)
	}
}

func TestSAMLSignIn_DisabledOrIncompleteNotListed(t *testing.T) {
	cases := map[string][4]string{ // name -> entity, url, cert, enabled
		"disabled":   {"e", "https://i/sso", "PEM", "no"},
		"no entity":  {"", "https://i/sso", "PEM", "yes"},
		"no sso url": {"e", "", "PEM", "yes"},
		"no cert":    {"e", "https://i/sso", "", "yes"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSAMLSignInFixture(t)
			f.put(t, f.acme, c[0], c[1], c[2], c[3] == "yes")
			got, err := f.svc.GetProvidersForTenant(context.Background(), "acme")
			if err != nil || len(got) != 0 {
				t.Fatalf("want no providers, got %+v %v", got, err)
			}
			if ok, _ := f.svc.HasUsableSSOPath(context.Background(), "acme"); ok {
				t.Fatal("no usable SSO path expected")
			}
		})
	}
}

func TestSAMLSignIn_UnknownSlugEmptyAndSameLookup(t *testing.T) {
	f := newSAMLSignInFixture(t)
	f.put(t, f.acme, "e", "https://i/sso", "PEM", true)
	got, err := f.svc.GetProvidersForTenant(context.Background(), "nope")
	if err != nil || len(got) != 0 {
		t.Fatalf("unknown slug answers empty, got %+v %v", got, err)
	}
	if *f.lookupHits != 1 {
		t.Fatalf("unknown slug must still run the SAML lookup (same cost), ran %d", *f.lookupHits)
	}
}

func TestSAMLSignIn_NeverListsAnotherOrganizationsConnection(t *testing.T) {
	f := newSAMLSignInFixture(t)
	other := f.put(t, f.oth, "e", "https://i/sso", "PEM", true)
	got, _ := f.svc.GetProvidersForTenant(context.Background(), "acme")
	if len(got) != 0 {
		t.Fatalf("acme must not list other's connection, got %+v", got)
	}
	got, _ = f.svc.GetProvidersForTenant(context.Background(), "other")
	if len(got) != 1 || got[0].ID != other.PathKey() {
		t.Fatalf("other lists its own connection, got %+v", got)
	}
}

func TestSAMLSignIn_OIDCStillFirstThenSAML(t *testing.T) {
	f := newSAMLSignInFixture(t)
	f.put(t, f.acme, "e", "https://i/sso", "PEM", true)
	f.svc.ipRepo = &fakeIPRepo{active: []*identityproviderdom.IdentityProvider{tenantEntraProvider()}}
	got, _ := f.svc.GetProvidersForTenant(context.Background(), "acme")
	if len(got) != 2 || got[0].ID != "ip-1" || got[1].Provider != "saml" {
		t.Fatalf("want OIDC then SAML, got %+v", got)
	}
}

func TestSAMLSignIn_LinkRowsSkipSAML(t *testing.T) {
	lf := newSSOLinkFixture(t)
	repo := newFakeSAMLRepo()
	p := samldom.New(shared.NewID(), lf.acme.ID(), "e", "https://i/sso", "PEM")
	p.SetEnabled(true)
	repo.byTenant[lf.acme.ID()] = p
	lf.svc.SetSAMLLookup(NewSAMLService(repo, nil, nil, logger.NewNop()))
	provs, _ := lf.svc.GetProvidersForTenant(context.Background(), "acme")
	if len(provs) != 2 {
		t.Fatalf("setup: want okta + saml listed, got %+v", provs)
	}
	rows := lf.svc.organizationLinkRows(context.Background(), lf.owner.ID().String(), lf.acme, nil, true, map[shared.ID]bool{})
	if len(rows) != 1 || rows[0].Provider != okta {
		t.Fatalf("linking is OIDC-only: want the okta row only, got %+v", rows)
	}
}

type fakeDomainOwner struct{ owner shared.ID }

func (d fakeDomainOwner) OwnerOfDomain(context.Context, string) (shared.ID, bool, error) {
	return d.owner, true, nil
}

type tenantsByID struct{ *linkTenants }

func (r tenantsByID) GetByID(_ context.Context, id shared.ID) (*tenantdom.Tenant, error) {
	for _, t := range r.bySlug {
		if t.ID() == id {
			return t, nil
		}
	}
	return nil, shared.ErrNotFound
}

func TestSAMLSignIn_DiscoveryRoutesSAMLOnlyOrgToSSO(t *testing.T) {
	f := newSAMLSignInFixture(t)
	f.put(t, f.acme, "e", "https://i/sso", "PEM", true)
	f.svc.tenantRepo = tenantsByID{f.tenants}
	f.svc.SetDomainOwnerLookup(fakeDomainOwner{owner: f.acme.ID()})
	f.svc.SetDiscoveryKey([]byte("0123456789abcdef0123456789abcdef"))
	res := f.svc.Discover(context.Background(), "user@corp.example.com")
	if res.Next != DiscoverNextSSO || res.Org == "" {
		t.Fatalf("a verified domain of a SAML-only org must route to SSO, got %+v", res)
	}
}
