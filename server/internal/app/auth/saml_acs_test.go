package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/openctemio/saml"
	dsig "github.com/russellhaering/goxmldsig"

	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type acsTenantRepo struct {
	tenantdom.Repository
	t *tenantdom.Tenant
}

func (r acsTenantRepo) GetByID(_ context.Context, id shared.ID) (*tenantdom.Tenant, error) {
	if r.t.ID() == id {
		return r.t, nil
	}
	return nil, shared.ErrNotFound
}

func (r acsTenantRepo) GetBySlug(_ context.Context, slug string) (*tenantdom.Tenant, error) {
	if r.t.Slug() == slug {
		return r.t, nil
	}
	return nil, shared.ErrNotFound
}

type acsSPProvider struct{ md *saml.EntityDescriptor }

func (p acsSPProvider) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return p.md, nil
}

// The ACS must read the IdP's POSTed form itself. crewjam's ParseResponse reads
// r.PostForm, which is empty until ParseForm runs, so before this fix every
// signed response was rejected as "invalid xml: no root" and SAML sign-in could
// never succeed. A valid signed assertion must now get past validation (here it
// stops at the password-account takeover guard, which proves it was parsed and
// verified).
func TestSAMLACS_ParsesPostedSignedResponse(t *testing.T) {
	_, err := runSAMLACS(t, false, time.Now())
	if errors.Is(err, ErrSAMLResponseInvalid) {
		t.Fatalf("a valid signed response was rejected (form not parsed?): %v", err)
	}
	if !errors.Is(err, ErrSSOFederatedTakeover) {
		t.Fatalf("expected the takeover guard after successful validation, got %v", err)
	}
}

// runSAMLACS runs an SP-initiated login (with ForceAuthn when forceAuthn)
// and posts back a signed assertion whose AuthnInstant is authnAt. The
// account is password-backed, so a response that passes validation stops at
// the takeover guard.
func runSAMLACS(t *testing.T, forceAuthn bool, authnAt time.Time) (*saml.IdpAuthnRequest, error) {
	t.Helper()
	f := newSAMLACSFixture(t)
	authn, resp := f.respond(t, forceAuthn, authnAt, nil)
	return authn, f.post(resp)
}

// samlACSFixture is one organization with SAML configured, its service and
// a test IdP holding the configured certificate's key.
type samlACSFixture struct {
	svc       *SAMLService
	repo      *fakeSAMLRepo
	tenant    *tenantdom.Tenant
	key       string // the connection's address key
	idp       *saml.IdentityProvider
	requestID string
	forced    bool
}

const samlACSBase = "https://app.example.com"

func newSAMLACSFixture(t *testing.T) *samlACSFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "idp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	tn, _ := tenantdom.NewTenant("Acme", "acme", shared.NewID().String())
	repo := newFakeSAMLRepo()
	connID := shared.NewID()
	repo.byTenant[tn.ID()] = samldom.Reconstruct(connID, tn.ID(), "https://idp.example.com/metadata",
		"https://idp.example.com/sso", certPEM, nil, "viewer", true, true, time.Now(), time.Now()).
		// The fixture IdP sends an emailAddress NameID: an older connection
		// that still accepts it, so these validation tests reach the account
		// checks. New connections refuse it (saml_stable_subject_test.go).
		WithLegacyEmailMatch(true)

	pwUser, _ := userdom.NewLocalUser("owner@acme.com", "Owner", "hash")
	sso := &SSOService{userRepo: &fakeUserRepo{byEmail: pwUser}, logger: logger.NewNop()}
	svc := NewSAMLService(repo, acsTenantRepo{t: tn}, sso, logger.NewNop())

	spMD := svc.baseServiceProvider(connID.String(), samlACSBase).Metadata()
	mdURL, _ := url.Parse("https://idp.example.com/metadata")
	ssoURL, _ := url.Parse("https://idp.example.com/sso")
	idp := &saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: *mdURL, SSOURL: *ssoURL,
		ServiceProviderProvider: acsSPProvider{md: spMD}, SignatureMethod: dsig.RSASHA256SignatureMethod}
	return &samlACSFixture{svc: svc, repo: repo, tenant: tn, key: connID.String(), idp: idp}
}

// respond starts a login and returns the IdP's base64 SAMLResponse. mutate,
// when set, runs after the assertion is made and before the response is
// signed and encoded.
func (f *samlACSFixture) respond(t *testing.T, forceAuthn bool, authnAt time.Time,
	mutate func(*saml.IdpAuthnRequest)) (*saml.IdpAuthnRequest, string) {
	t.Helper()
	login, err := f.svc.Login(context.Background(), f.key, samlACSBase, forceAuthn, LeavingInput{})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	f.requestID, f.forced = login.RequestID, forceAuthn
	authnHTTP, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, login.RedirectURL, nil)
	authn, err := saml.NewIdpAuthnRequest(f.idp, authnHTTP)
	if err != nil {
		t.Fatal(err)
	}
	if err := authn.Validate(); err != nil {
		t.Fatalf("authn request: %v", err)
	}
	now := time.Now()
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(authn, &saml.Session{
		ID: "s", CreateTime: authnAt, ExpireTime: now.Add(time.Hour), Index: "1",
		NameID: "owner@acme.com", NameIDFormat: string(saml.EmailAddressNameIDFormat), UserEmail: "owner@acme.com",
	}); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(authn)
	}
	form, err := authn.PostBinding()
	if err != nil {
		t.Fatal(err)
	}
	return authn, form.SAMLResponse
}

// post sends samlResponse to the ACS as the browser would, bound to the last
// login's request ID.
func (f *samlACSFixture) post(samlResponse string) error {
	body := url.Values{"SAMLResponse": {samlResponse}}.Encode()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/saml/acme/acs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, err := f.svc.ACS(context.Background(), f.key, samlACSBase, r, []string{f.requestID}, f.forced)
	return err
}

// Step-up for a SAML account: the re-sign-in sends ForceAuthn and the ACS
// refuses an assertion whose AuthnInstant is not fresh.
func TestSAMLForceAuthn(t *testing.T) {
	authn, err := runSAMLACS(t, true, time.Now())
	if authn.Request.ForceAuthn == nil || !*authn.Request.ForceAuthn {
		t.Fatal("the re-authentication AuthnRequest must carry ForceAuthn")
	}
	if !errors.Is(err, ErrSSOFederatedTakeover) {
		t.Fatalf("a fresh forced authentication must pass validation, got %v", err)
	}
	if _, err := runSAMLACS(t, true, time.Now().Add(-time.Hour)); !errors.Is(err, ErrSAMLResponseInvalid) {
		t.Fatalf("an hour-old AuthnInstant answered a ForceAuthn request, got %v", err)
	}
	plain, err := runSAMLACS(t, false, time.Now().Add(-time.Hour))
	if plain.Request.ForceAuthn != nil && *plain.Request.ForceAuthn {
		t.Fatal("an ordinary sign-in must not force re-authentication")
	}
	if !errors.Is(err, ErrSSOFederatedTakeover) {
		t.Fatalf("an ordinary sign-in with an old AuthnInstant must pass validation, got %v", err)
	}
}

func TestAssertionAuthnInstant(t *testing.T) {
	early, late := time.Now().Add(-time.Hour), time.Now()
	a := &saml.Assertion{AuthnStatements: []saml.AuthnStatement{{AuthnInstant: early}, {AuthnInstant: late}}}
	if got := assertionAuthnInstant(a); !got.Equal(late) {
		t.Fatalf("got %v, want the latest instant", got)
	}
	if got := assertionAuthnInstant(&saml.Assertion{}); !got.IsZero() {
		t.Fatalf("no statement: %v", got)
	}
}

// Signing-key rollover: the configuration holds the IdP's next and current
// certificates; an assertion signed with either verifies, and one signed by a
// key whose certificate is not configured does not.
func TestSAMLACS_SeveralSigningCertificates(t *testing.T) {
	f := newSAMLACSFixture(t)
	repo := f.svc.repo.(*fakeSAMLRepo)
	var tenantID shared.ID
	var p *samldom.SAMLProvider
	for id, cfg := range repo.byTenant {
		tenantID, p = id, cfg
	}
	idpCert := p.IDPCertificate()
	other := genTestCertPEM(t)
	setCerts := func(certs string) {
		repo.byTenant[tenantID] = samldom.Reconstruct(p.ID(), tenantID, p.IDPEntityID(), p.IDPSSOURL(), certs,
			nil, "viewer", true, true, time.Now(), time.Now()).WithLegacyEmailMatch(true)
	}

	// The IdP's key is the SECOND configured certificate.
	setCerts(other + idpCert)
	_, resp := f.respond(t, false, time.Now(), nil)
	if err := f.post(resp); !errors.Is(err, ErrSSOFederatedTakeover) {
		t.Fatalf("assertion signed by the second certificate must verify (then stop at the takeover guard), got %v", err)
	}

	// Only an unrelated certificate configured: the signature must not verify.
	setCerts(other)
	_, resp = f.respond(t, false, time.Now(), nil)
	err := f.post(resp)
	if err == nil || errors.Is(err, ErrSSOFederatedTakeover) {
		t.Fatalf("assertion signed by an unconfigured key must be refused, got %v", err)
	}
}

// An IdP that signs without an embedded certificate (KeyInfo omitted, as the
// metadata-based trust model allows) must still sign in once several
// certificates are stored: the library falls back to the stored certificate
// only when exactly one is configured, so each is tried in turn.
func TestSAMLACS_NoEmbeddedCertificateTriesEveryStoredCertificate(t *testing.T) {
	f := newSAMLACSFixture(t)
	repo := f.svc.repo.(*fakeSAMLRepo)
	var tenantID shared.ID
	var p *samldom.SAMLProvider
	for id, cfg := range repo.byTenant {
		tenantID, p = id, cfg
	}
	idpCert := p.IDPCertificate()
	other, other2 := genTestCertPEM(t), genTestCertPEM(t)
	setCerts := func(certs string) {
		repo.byTenant[tenantID] = samldom.Reconstruct(p.ID(), tenantID, p.IDPEntityID(), p.IDPSSOURL(), certs,
			nil, "viewer", true, true, time.Now(), time.Now()).WithLegacyEmailMatch(true)
	}
	// Assertion-only signature, no KeyInfo.
	bare := func(resp string) string {
		return editResponse(t, resp, func(root *etree.Element) {
			root.RemoveChild(childByTag(root, "Signature"))
			sig := childByTag(childByTag(root, "Assertion"), "Signature")
			sig.RemoveChild(childByTag(sig, "KeyInfo"))
		})
	}

	setCerts(other + idpCert + other2)
	_, resp := f.respond(t, false, time.Now(), nil)
	if err := f.post(bare(resp)); !errors.Is(err, ErrSSOFederatedTakeover) {
		t.Fatalf("a signature without an embedded certificate must verify against the matching stored one, got %v", err)
	}

	// None of the stored certificates is the signer's.
	setCerts(other + other2)
	_, resp = f.respond(t, false, time.Now(), nil)
	if err := f.post(bare(resp)); err == nil || errors.Is(err, ErrSSOFederatedTakeover) {
		t.Fatalf("no stored certificate matches: must be refused, got %v", err)
	}
}

// An embedded certificate still has to be one of the stored certificates:
// the fallback applies only when the signature carries none.
func TestSAMLACS_EmbeddedCertificateMustMatchAStoredOne(t *testing.T) {
	f := newSAMLACSFixture(t)
	repo := f.svc.repo.(*fakeSAMLRepo)
	var tenantID shared.ID
	var p *samldom.SAMLProvider
	for id, cfg := range repo.byTenant {
		tenantID, p = id, cfg
	}
	other, other2 := genTestCertPEM(t), genTestCertPEM(t)
	repo.byTenant[tenantID] = samldom.Reconstruct(p.ID(), tenantID, p.IDPEntityID(), p.IDPSSOURL(), other+other2,
		nil, "viewer", true, true, time.Now(), time.Now()).WithLegacyEmailMatch(true)
	_, resp := f.respond(t, false, time.Now(), nil)
	if err := f.post(resp); err == nil || errors.Is(err, ErrSSOFederatedTakeover) {
		t.Fatalf("an embedded certificate that is not stored must be refused, got %v", err)
	}
}
