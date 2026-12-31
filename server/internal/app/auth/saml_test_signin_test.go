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

	"github.com/openctemio/saml"

	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

const samlTestAdmin = "admin-1"

// startedTest starts a test as samlTestAdmin and returns the link token and
// test id.
func startedTest(t *testing.T, f *samlACSFixture, in SAMLTestInput) (token, testID string) {
	t.Helper()
	start, err := f.svc.StartTest(context.Background(), f.tenant.ID(), samlTestAdmin, samlACSBase, in)
	if err != nil {
		t.Fatalf("StartTest: %v", err)
	}
	u, err := url.Parse(start.URL)
	if err != nil {
		t.Fatal(err)
	}
	if want := "/api/v1/auth/saml/" + f.key + "/test"; u.Path != want || u.RawQuery != "" {
		t.Fatalf("link %q, want path %q and no query (the token is posted)", start.URL, want)
	}
	if start.Token == "" {
		t.Fatal("no token")
	}
	return start.Token, start.TestID
}

// testResponse opens the link (BeginTest) and returns the IdP's signed
// response to the test request, and the request ID the cookie would carry.
func testResponse(t *testing.T, f *samlACSFixture, token string, mutate func(*saml.IdpAuthnRequest)) (string, string) {
	t.Helper()
	redirect, requestID, err := f.svc.BeginTest(context.Background(), f.key, samlACSBase, token)
	if err != nil {
		t.Fatalf("BeginTest: %v", err)
	}
	authnHTTP, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, redirect, nil)
	authn, err := saml.NewIdpAuthnRequest(f.idp, authnHTTP)
	if err != nil {
		t.Fatal(err)
	}
	if err := authn.Validate(); err != nil {
		t.Fatalf("authn request: %v", err)
	}
	now := time.Now()
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(authn, &saml.Session{
		ID: "s", CreateTime: now, ExpireTime: now.Add(time.Hour), Index: "1",
		NameID: "nid-ana", NameIDFormat: string(saml.PersistentNameIDFormat), UserEmail: "ana@acme.com",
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
	return form.SAMLResponse, requestID
}

func postTest(t *testing.T, f *samlACSFixture, samlResponse, requestID string) bool {
	t.Helper()
	body := url.Values{"SAMLResponse": {samlResponse}}.Encode()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/auth/saml/"+f.key+"/acs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handled, err := f.svc.CompleteTest(context.Background(), f.key, samlACSBase, r, []string{requestID})
	if err != nil {
		t.Fatalf("CompleteTest: %v", err)
	}
	return handled
}

func readResult(t *testing.T, f *samlACSFixture, testID string) *SAMLTestResult {
	t.Helper()
	res, err := f.svc.TestResult(context.Background(), f.tenant.ID(), samlTestAdmin, testID)
	if err != nil {
		t.Fatalf("TestResult: %v", err)
	}
	return res
}

// A passing test reports who signed in and the stable subject, and signs no
// one in: no identity is bound, and the connection may be off.
func TestSAMLTest_PassesWithoutSigningIn(t *testing.T) {
	f := newStrictSAMLFixture(t)
	f.repo.byTenant[f.tenant.ID()].SetEnabled(false)
	ids := newMemIdentities()
	f.svc.sso.SetIdentityRepo(ids)

	token, testID := startedTest(t, f, SAMLTestInput{})
	if got := readResult(t, f, testID); got.Status != SAMLTestPending {
		t.Fatalf("status before the answer = %q, want pending", got.Status)
	}
	resp, reqID := testResponse(t, f, token, nil)
	if !postTest(t, f, resp, reqID) {
		t.Fatal("a response to a test request was not handled as a test")
	}
	got := readResult(t, f, testID)
	if got.Status != SAMLTestPassed || got.Email != "ana@acme.com" || got.Domain != "acme.com" ||
		got.StableSubject != SAMLTestSubjectPersistent || got.CheckedAt == nil {
		t.Fatalf("result = %+v", got)
	}
	if len(ids.rows) != 0 {
		t.Fatalf("a test bound %d identities", len(ids.rows))
	}
}

// The tested values are the draft ones: a draft certificate that did not sign
// the response fails on the signature and reports nobody.
func TestSAMLTest_UsesDraftTrustAndRefusesForgedSignature(t *testing.T) {
	f := newStrictSAMLFixture(t)
	saved := f.repo.byTenant[f.tenant.ID()]
	token, testID := startedTest(t, f, SAMLTestInput{
		IDPEntityID: saved.IDPEntityID(), IDPSSOURL: saved.IDPSSOURL(), IDPCertificate: otherCertPEM(t),
	})
	resp, reqID := testResponse(t, f, token, nil)
	postTest(t, f, resp, reqID)
	got := readResult(t, f, testID)
	if got.Status != SAMLTestFailed || got.Reason != SAMLTestReasonInvalidResponse || got.Detail != SAMLTestDetailSignature {
		t.Fatalf("result = %+v, want a signature failure", got)
	}
	if got.Email != "" {
		t.Fatalf("a refused response must not report who signed in: %+v", got)
	}
}

// An e-mail NameID fails the test with the reason that names the fix.
func TestSAMLTest_NoStableSubjectIsNamed(t *testing.T) {
	f := newStrictSAMLFixture(t)
	token, testID := startedTest(t, f, SAMLTestInput{})
	resp, reqID := testResponse(t, f, token, withNameIDFormat(string(saml.EmailAddressNameIDFormat), "ana@acme.com"))
	postTest(t, f, resp, reqID)
	if got := readResult(t, f, testID); got.Status != SAMLTestFailed || got.Reason != SAMLTestReasonNoStableID {
		t.Fatalf("result = %+v, want no_stable_id", got)
	}
}

// The link works once, and only at its own connection's address.
func TestSAMLTest_LinkSingleUseAndBoundToConnection(t *testing.T) {
	f := newStrictSAMLFixture(t)
	ctx := context.Background()
	token, _ := startedTest(t, f, SAMLTestInput{})
	if _, _, err := f.svc.BeginTest(ctx, "00000000-0000-0000-0000-000000000001", samlACSBase, token); !errors.Is(err, ErrSAMLTestLinkInvalid) {
		t.Fatalf("another connection: got %v", err)
	}
	// Refused above and consumed: not usable at the right address either.
	if _, _, err := f.svc.BeginTest(ctx, f.key, samlACSBase, token); !errors.Is(err, ErrSAMLTestLinkInvalid) {
		t.Fatalf("after a refused use: got %v", err)
	}
	token2, _ := startedTest(t, f, SAMLTestInput{})
	if _, _, err := f.svc.BeginTest(ctx, f.key, samlACSBase, token2); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if _, _, err := f.svc.BeginTest(ctx, f.key, samlACSBase, token2); !errors.Is(err, ErrSAMLTestLinkInvalid) {
		t.Fatalf("second use: got %v", err)
	}
	if _, _, err := f.svc.BeginTest(ctx, f.key, samlACSBase, "made-up"); !errors.Is(err, ErrSAMLTestLinkInvalid) {
		t.Fatalf("unknown token: got %v", err)
	}
}

// A result is readable only by the administrator who started it, in its
// organization; anything else reads as not found.
func TestSAMLTest_ResultOnlyForRequesterInOrganization(t *testing.T) {
	f := newStrictSAMLFixture(t)
	ctx := context.Background()
	_, testID := startedTest(t, f, SAMLTestInput{})
	other, _ := tenantdom.NewTenant("Other", "other", "00000000-0000-0000-0000-0000000000aa")
	if _, err := f.svc.TestResult(ctx, other.ID(), samlTestAdmin, testID); !errors.Is(err, ErrSAMLTestNotFound) {
		t.Fatalf("other organization: got %v", err)
	}
	if _, err := f.svc.TestResult(ctx, f.tenant.ID(), "admin-2", testID); !errors.Is(err, ErrSAMLTestNotFound) {
		t.Fatalf("other administrator: got %v", err)
	}
	if _, err := f.svc.TestResult(ctx, f.tenant.ID(), samlTestAdmin, "not-an-id"); !errors.Is(err, ErrSAMLTestNotFound) {
		t.Fatalf("malformed id: got %v", err)
	}
}

// A normal sign-in's response is not a test: CompleteTest leaves it to the
// ACS. A test request is completed once only.
func TestSAMLTest_NormalSignInNotHandledAndTestNotReplayed(t *testing.T) {
	f := newStrictSAMLFixture(t)
	login, err := f.svc.Login(context.Background(), f.key, samlACSBase, false, LeavingInput{})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/acs", strings.NewReader("SAMLResponse=x"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if handled, err := f.svc.CompleteTest(context.Background(), f.key, samlACSBase, r, []string{login.RequestID}); handled || err != nil {
		t.Fatalf("normal sign-in: handled=%v err=%v", handled, err)
	}

	token, _ := startedTest(t, f, SAMLTestInput{})
	resp, reqID := testResponse(t, f, token, nil)
	if !postTest(t, f, resp, reqID) {
		t.Fatal("test not handled")
	}
	if postTest(t, f, resp, reqID) {
		t.Fatal("the same test request was handled twice")
	}
}

// The tested values follow the save rules; the sign-in URL must be an
// absolute http(s) address; a requester is required.
func TestSAMLTest_StartValidates(t *testing.T) {
	f := newStrictSAMLFixture(t)
	ctx := context.Background()
	saved := f.repo.byTenant[f.tenant.ID()]
	for name, in := range map[string]SAMLTestInput{
		"script url":  {IDPEntityID: "x", IDPSSOURL: "javascript:alert(1)", IDPCertificate: saved.IDPCertificate()},
		"relative":    {IDPEntityID: "x", IDPSSOURL: "/sso", IDPCertificate: saved.IDPCertificate()},
		"no cert":     {IDPEntityID: "x", IDPSSOURL: "https://idp.example.com/sso"},
		"no entityid": {IDPSSOURL: "https://idp.example.com/sso", IDPCertificate: saved.IDPCertificate()},
	} {
		if _, err := f.svc.StartTest(ctx, f.tenant.ID(), samlTestAdmin, samlACSBase, in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := f.svc.StartTest(ctx, f.tenant.ID(), "", samlACSBase, SAMLTestInput{}); err == nil {
		t.Error("no requester: accepted")
	}
}

// No address yet: nothing to test against.
func TestSAMLTest_NeedsAnAddress(t *testing.T) {
	f := newStrictSAMLFixture(t)
	delete(f.repo.byTenant, f.tenant.ID())
	if _, err := f.svc.StartTest(context.Background(), f.tenant.ID(), samlTestAdmin, samlACSBase, SAMLTestInput{}); !errors.Is(err, ErrSAMLNoAddress) {
		t.Fatalf("got %v, want ErrSAMLNoAddress", err)
	}
}

func otherCertPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
