package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// Scenarios of server/docs/specs/identity-provider-sign-in.md, part A, against
// the mock directory of sso_entra_callback_test.go.

const (
	ssoTestAdmin  = "admin-1"
	ssoTestAppURL = "https://app.example.com"
	entraID       = string(identityproviderdom.ProviderEntraID)
)

// testTenants finds the fixture's organization by id as well as by slug.
type testTenants struct{ cbTenantRepo }

func (r testTenants) GetByID(_ context.Context, id shared.ID) (*tenantdom.Tenant, error) {
	if id == r.t.ID() {
		return r.t, nil
	}
	return nil, shared.ErrNotFound
}

// ownIPs answers only for the organization that holds the provider.
type ownIPs struct {
	identityproviderdom.Repository
	ip *identityproviderdom.IdentityProvider
}

func (r ownIPs) GetByTenantAndProvider(_ context.Context, tenantID string, p identityproviderdom.Provider) (*identityproviderdom.IdentityProvider, error) {
	if r.ip != nil && r.ip.TenantID() == tenantID && r.ip.Provider() == p {
		return r.ip, nil
	}
	return nil, identityproviderdom.ErrNotFound
}

type ssoTestFixture struct {
	*entraFixture
	tenant *tenantdom.Tenant
	ids    *memIdentities
	sent   *countingTransport
}

// countingTransport records every outbound request and its form.
type countingTransport struct {
	next  http.RoundTripper
	calls int
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls++
	return c.next.RoundTrip(r)
}

// newSSOTestFixture is an organization whose saved provider is off.
func newSSOTestFixture(t *testing.T, tok entraToken) *ssoTestFixture {
	t.Helper()
	f := newEntraFixture(t, entraOrgDir, tok, contosoVerified)
	tn := f.svc.tenantRepo.(cbTenantRepo).t
	ip, err := f.svc.ipRepo.GetByTenantAndProvider(context.Background(), tn.ID().String(), identityproviderdom.ProviderEntraID)
	if err != nil {
		t.Fatal(err)
	}
	ip.SetActive(false)
	f.svc.tenantRepo = testTenants{cbTenantRepo{t: tn}}
	f.svc.ipRepo = ownIPs{ip: ip}
	ids := newMemIdentities()
	f.svc.SetIdentityRepo(ids)
	sent := &countingTransport{next: f.idp}
	client := &http.Client{Transport: sent, Timeout: 5 * time.Second}
	f.svc.httpClient = client
	f.svc.oidcVerifier = newOIDCVerifier(client, logger.NewNop())
	return &ssoTestFixture{entraFixture: f, tenant: tn, ids: ids, sent: sent}
}

func draftEntra() SSOTestInput {
	return SSOTestInput{Provider: entraID, ClientID: entraClientID, ClientSecret: "draft-secret", TenantIdentifier: entraOrgDir}
}

// open starts a test and opens it in a browser; it returns the test id, the
// state sent to the provider and the browser's binding secret.
func (f *ssoTestFixture) open(t *testing.T, in SSOTestInput) (testID, state, binding string) {
	t.Helper()
	ctx := context.Background()
	start, err := f.svc.StartProviderTest(ctx, f.tenant.ID(), ssoTestAdmin, ssoTestAppURL, in)
	if err != nil {
		t.Fatalf("StartProviderTest: %v", err)
	}
	if want := ssoTestAppURL + SSOTestPath + in.Provider; start.URL != want || start.Token == "" {
		t.Fatalf("start = %+v, want the address %q and a token", start, want)
	}
	res, err := f.svc.BeginProviderTest(ctx, in.Provider, start.Token)
	if err != nil {
		t.Fatalf("BeginProviderTest: %v", err)
	}
	u, err := url.Parse(res.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("redirect_uri") != entraRedirect {
		t.Fatalf("redirect_uri = %q, want the one a sign-in uses", q.Get("redirect_uri"))
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
		t.Fatal("a test must send PKCE S256 and a nonce, as a sign-in does")
	}
	if !strings.HasPrefix(q.Get("state"), SSOTestStatePrefix) || res.BrowserBinding == "" {
		t.Fatal("a test needs a state of its own and a browser binding")
	}
	f.idp.nonce = q.Get("nonce")
	return start.TestID, q.Get("state"), res.BrowserBinding
}

func (f *ssoTestFixture) finish(t *testing.T, testID, state, binding string) *SSOTestResult {
	t.Helper()
	if err := f.svc.CompleteProviderTest(context.Background(), SSOTestCallback{
		Provider: entraID, State: state, Code: "the-code", BrowserBinding: binding,
	}); err != nil {
		t.Fatalf("CompleteProviderTest: %v", err)
	}
	return f.result(t, testID)
}

func (f *ssoTestFixture) result(t *testing.T, testID string) *SSOTestResult {
	t.Helper()
	res, err := f.svc.ProviderTestResult(context.Background(), f.tenant.ID(), ssoTestAdmin, testID)
	if err != nil {
		t.Fatalf("ProviderTestResult: %v", err)
	}
	return res
}

func (f *ssoTestFixture) requireNothingWritten(t *testing.T) {
	t.Helper()
	if len(f.users.byEmail) != 0 || len(f.members.created) != 0 || len(f.ids.rows) != 0 {
		t.Fatalf("a test wrote users=%d members=%d identities=%d",
			len(f.users.byEmail), len(f.members.created), len(f.ids.rows))
	}
}

func (f *ssoTestFixture) start(in SSOTestInput) error {
	_, err := f.svc.StartProviderTest(context.Background(), f.tenant.ID(), ssoTestAdmin, ssoTestAppURL, in)
	return err
}

// Scenario 1: values that are not saved, on a connection that is off.
func TestSSOTest_PassesWithoutSigningIn(t *testing.T) {
	f := newSSOTestFixture(t, goodEntraToken())
	id, state, binding := f.open(t, draftEntra())
	if got := f.result(t, id); got.Status != SSOTestPending {
		t.Fatalf("status before the answer = %q, want pending", got.Status)
	}
	got := f.finish(t, id, state, binding)
	if got.Status != SSOTestPassed || got.Reason != "" || got.Email != "alice@contoso.com" || got.Domain != "contoso.com" ||
		got.DomainVerified == nil || !*got.DomainVerified || got.CheckedAt == nil {
		t.Fatalf("result = %+v", got)
	}
	f.requireNothingWritten(t)
	if f.idp.gotPKCE == "" || f.idp.gotRedir != entraRedirect {
		t.Fatal("the code must be redeemed with the PKCE verifier and the same redirect address")
	}
}

// Scenarios 2 to 4: each refusal has one reason and names nobody.
func TestSSOTest_Refusals(t *testing.T) {
	with := func(change func(*entraToken)) entraToken { tok := goodEntraToken(); change(&tok); return tok }
	domains := draftEntra()
	domains.AllowedDomains = []string{"example.org"}
	cases := []struct {
		name           string
		tok            entraToken
		in             SSOTestInput
		tokenError     string
		reason, detail string
	}{
		{"wrong secret", goodEntraToken(), draftEntra(), "invalid_client", SSOTestReasonClientRefused, ""},
		{"code refused", goodEntraToken(), draftEntra(), "invalid_grant", SSOTestReasonExchangeFailed, ""},
		{"unknown provider text", goodEntraToken(), draftEntra(), "<b>secret</b>", SSOTestReasonExchangeFailed, ""},
		{"unverified e-mail", with(func(k *entraToken) { k.edov = false }), draftEntra(), "", SSOTestReasonEmailUnverified, ""},
		{"no e-mail", with(func(k *entraToken) { k.noEmail = true }), draftEntra(), "", SSOTestReasonNoEmail, ""},
		{"another directory", with(func(k *entraToken) { k.tid = entraOtherDir }), draftEntra(), "", SSOTestReasonInvalidToken, SSOTestDetailIssuer},
		{"another audience", with(func(k *entraToken) { k.aud = "someone-else" }), draftEntra(), "", SSOTestReasonInvalidToken, SSOTestDetailAudience},
		{"another nonce", with(func(k *entraToken) { k.nonce = "replayed" }), draftEntra(), "", SSOTestReasonInvalidToken, SSOTestDetailNonce},
		{"domain not allowed", goodEntraToken(), domains, "", SSOTestReasonDomainNotAllowed, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSSOTestFixture(t, c.tok)
			id, state, binding := f.open(t, c.in)
			if c.tokenError != "" {
				f.sent.next = tokenRefusal(c.tokenError)
			}
			got := f.finish(t, id, state, binding)
			if got.Status != SSOTestFailed || got.Reason != c.reason || got.Detail != c.detail {
				t.Fatalf("result = %+v, want %s/%s", got, c.reason, c.detail)
			}
			if got.Email != "" || got.Name != "" || got.Domain != "" {
				t.Fatalf("a refused test names a person: %+v", got)
			}
			f.requireNothingWritten(t)
		})
	}
}

// tokenRefusal answers every request like a token endpoint that refuses.
func tokenRefusal(code string) http.RoundTripper {
	return roundTripFunc(func(*http.Request) (*http.Response, error) {
		b, _ := json.Marshal(map[string]string{"error": code, "error_description": "free text"})
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{},
			Body: io.NopCloser(bytes.NewReader(b))}, nil
	})
}

// The provider refuses before a code exists: only a standard code is kept.
func TestSSOTest_ProviderRefused(t *testing.T) {
	for given, want := range map[string]string{"access_denied": "access_denied", "AADSTS50105 <script>": SSOTestDetailOther} {
		f := newSSOTestFixture(t, goodEntraToken())
		id, state, binding := f.open(t, draftEntra())
		if err := f.svc.CompleteProviderTest(context.Background(), SSOTestCallback{
			Provider: entraID, State: state, Error: given, BrowserBinding: binding,
		}); err != nil {
			t.Fatal(err)
		}
		if got := f.result(t, id); got.Status != SSOTestFailed || got.Reason != SSOTestReasonProviderRefused || got.Detail != want {
			t.Fatalf("%q: result = %+v, want detail %q", given, got, want)
		}
		if f.sent.calls != 0 {
			t.Fatal("nothing may be redeemed after a refusal")
		}
	}
}

// Scenario 5: another browser redeems nothing, and spends the test.
func TestSSOTest_OtherBrowser(t *testing.T) {
	f := newSSOTestFixture(t, goodEntraToken())
	id, state, binding := f.open(t, draftEntra())
	if got := f.finish(t, id, state, "not-the-binding"); got.Status != SSOTestFailed || got.Reason != SSOTestReasonOtherBrowser {
		t.Fatalf("result = %+v", got)
	}
	if f.sent.calls != 0 {
		t.Fatal("a code from another browser was redeemed")
	}
	err := f.svc.CompleteProviderTest(context.Background(), SSOTestCallback{Provider: entraID, State: state, Code: "the-code", BrowserBinding: binding})
	if !errors.Is(err, ErrSSOTestLinkInvalid) {
		t.Fatalf("the test was used again: %v", err)
	}
}

// Scenario 6: a test state signs nobody in, and a sign-in state is no test.
func TestSSOTest_StatesDoNotMix(t *testing.T) {
	f := newSSOTestFixture(t, goodEntraToken())
	_, state, binding := f.open(t, draftEntra())
	res, err := f.svc.HandleCallback(context.Background(), SSOCallbackInput{
		Provider: entraID, Code: "the-code", State: state, BrowserBinding: binding, RedirectURI: entraRedirect,
	})
	if !errors.Is(err, ErrSSOInvalidState) || res != nil {
		t.Fatalf("sign-in with a test state: %+v, %v", res, err)
	}
	f.requireNothingWritten(t)

	f.svc.ipRepo.(ownIPs).ip.SetActive(true)
	auth := f.authorize(t)
	err = f.svc.CompleteProviderTest(context.Background(), SSOTestCallback{
		Provider: entraID, State: auth.State, Code: "the-code", BrowserBinding: auth.BrowserBinding,
	})
	if !errors.Is(err, ErrSSOTestLinkInvalid) {
		t.Fatalf("test with a sign-in state: %v", err)
	}
	if _, err := f.callback(auth, entraRedirect); err != nil {
		t.Fatalf("the sign-in was spent by the test callback: %v", err)
	}
}

// Scenario 7: the stored secret goes only where it was stored for.
func TestSSOTest_StoredSecret(t *testing.T) {
	f := newSSOTestFixture(t, goodEntraToken())
	in := draftEntra()
	in.ClientSecret = ""
	var sentSecret string
	f.sent.next = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost {
			rc, _ := r.GetBody()
			b, _ := io.ReadAll(rc)
			form, _ := url.ParseQuery(string(b))
			sentSecret = form.Get("client_secret")
		}
		return f.idp.RoundTrip(r)
	})
	id, state, binding := f.open(t, in)
	if got := f.finish(t, id, state, binding); got.Status != SSOTestPassed || sentSecret != "client-secret" {
		t.Fatalf("result = %+v, stored secret used = %v", got, sentSecret == "client-secret")
	}

	calls := f.sent.calls
	in.TenantIdentifier = entraOtherDir
	if err := f.start(in); !errors.Is(err, ErrSSOTestSecretNeeded) {
		t.Fatalf("another directory without a secret: %v", err)
	}
	if f.sent.calls != calls {
		t.Fatal("a refused test sent a request")
	}
}

// Scenario 8: another organization's stored secret, and another reader.
func TestSSOTest_OnlyRequesterInOrganization(t *testing.T) {
	ctx := context.Background()
	f := newSSOTestFixture(t, goodEntraToken())
	id, state, binding := f.open(t, draftEntra())
	f.finish(t, id, state, binding)
	for name, read := range map[string]func() (*SSOTestResult, error){
		"another organization":  func() (*SSOTestResult, error) { return f.svc.ProviderTestResult(ctx, shared.NewID(), ssoTestAdmin, id) },
		"another administrator": func() (*SSOTestResult, error) { return f.svc.ProviderTestResult(ctx, f.tenant.ID(), "admin-2", id) },
		"no administrator":      func() (*SSOTestResult, error) { return f.svc.ProviderTestResult(ctx, f.tenant.ID(), "", id) },
		"a made-up id":          func() (*SSOTestResult, error) { return f.svc.ProviderTestResult(ctx, f.tenant.ID(), ssoTestAdmin, "x") },
	} {
		if _, err := read(); !errors.Is(err, ErrSSOTestNotFound) {
			t.Fatalf("%s: %v, want not found", name, err)
		}
	}

	other, _ := tenantdom.NewTenant("Other", "other", shared.NewID().String())
	f.svc.tenantRepo = testTenants{cbTenantRepo{t: other}}
	in := draftEntra()
	in.ClientSecret = ""
	if _, err := f.svc.StartProviderTest(ctx, other.ID(), ssoTestAdmin, ssoTestAppURL, in); !errors.Is(err, ErrSSOTestSecretNeeded) {
		t.Fatalf("another organization's stored secret: %v", err)
	}
	if _, err := f.svc.StartProviderTest(ctx, shared.NewID(), ssoTestAdmin, ssoTestAppURL, draftEntra()); !errors.Is(err, ErrSSOTestNotFound) {
		t.Fatalf("unknown organization: %v", err)
	}
}

// A test follows the rules of saving, and its token works once, for its
// provider.
func TestSSOTest_StartRulesAndToken(t *testing.T) {
	f := newSSOTestFixture(t, goodEntraToken())
	for name, change := range map[string]func(*SSOTestInput){
		"unknown provider":    func(in *SSOTestInput) { in.Provider = "nope" },
		"no client id":        func(in *SSOTestInput) { in.ClientID = " " },
		"common directory":    func(in *SSOTestInput) { in.TenantIdentifier = "common" },
		"okta without a site": func(in *SSOTestInput) { in.Provider, in.TenantIdentifier = "okta", "" },
		"okta elsewhere":      func(in *SSOTestInput) { in.Provider, in.TenantIdentifier = "okta", "https://10.0.0.1" },
	} {
		in := draftEntra()
		change(&in)
		if err := f.start(in); err == nil {
			t.Fatalf("%s was accepted (%v)", name, err)
		}
	}
	if _, err := f.svc.StartProviderTest(context.Background(), f.tenant.ID(), ssoTestAdmin, "https://other.example.com", draftEntra()); !errors.Is(err, ErrSSOInvalidRedirectURI) {
		t.Fatalf("an app address sign-in does not allow: %v", err)
	}
	start, err := f.svc.StartProviderTest(context.Background(), f.tenant.ID(), ssoTestAdmin, ssoTestAppURL, draftEntra())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.BeginProviderTest(context.Background(), "okta", start.Token); !errors.Is(err, ErrSSOTestLinkInvalid) {
		t.Fatalf("token at another provider: %v", err)
	}
	if _, err := f.svc.BeginProviderTest(context.Background(), entraID, start.Token); !errors.Is(err, ErrSSOTestLinkInvalid) {
		t.Fatalf("token used twice: %v", err)
	}
}

// Requirement 6: the records never hold the secret or the token in clear.
func TestSSOTest_RecordsHoldNoClearSecret(t *testing.T) {
	f := newSSOTestFixture(t, goodEntraToken())
	f.svc.encryptor = reversingEncryptor{}
	store := newMemorySAMLTestStore()
	f.svc.SetTestStore(store)
	start, err := f.svc.StartProviderTest(context.Background(), f.tenant.ID(), ssoTestAdmin, ssoTestAppURL, draftEntra())
	if err != nil {
		t.Fatal(err)
	}
	if len(store.vals) == 0 {
		t.Fatal("no record")
	}
	for k, v := range store.vals {
		for _, clear := range []string{"draft-secret", start.Token} {
			if strings.Contains(k+v.v, clear) {
				t.Fatalf("record %q holds %q in clear", k, clear)
			}
		}
	}
}

// reversingEncryptor makes stored text differ from its plain form.
type reversingEncryptor struct{}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func (reversingEncryptor) EncryptString(s string) (string, error) { return reverse(s), nil }
func (reversingEncryptor) DecryptString(s string) (string, error) { return reverse(s), nil }

// Every way the verifier can refuse an id_token has a detail of its own kind:
// the errors written in pkg/oidc (read from its source, so a new or reworded one
// is noticed) and those of the JWT library.
func TestSSOTest_EveryVerifierErrorHasADetail(t *testing.T) {
	// Our own mistakes and checks a test never asks for.
	expectedOther := map[string]bool{
		"incomplete expectations":                                    true,
		"incomplete token policy":                                    true,
		"id_token: the provider did not authenticate the user again": true,
		// The lookup of an Entra ID directory by its domain, not a token check.
		"no single directory for the domain": true,
		"discovery: invalid document":        true,
	}
	src := ""
	for _, f := range []string{"verify.go", "issuers.go"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "pkg", "oidc", f))
		if err != nil {
			t.Fatal(err)
		}
		src += string(b)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "pkg", "oidc", "oidc.go"))
	if err != nil {
		t.Fatal(err)
	}
	_, verify, ok := strings.Cut(string(b), "func (c *Client) VerifyIDToken(")
	if !ok {
		t.Fatal("VerifyIDToken not found")
	}
	verify, _, _ = strings.Cut(verify, "\n}\n")
	found := regexp.MustCompile(`errors\.New\("([^"]+)"\)`).FindAllStringSubmatch(src+verify, -1)
	if len(found) < 15 {
		t.Fatalf("only %d errors read from pkg/oidc: did the files move?", len(found))
	}
	for _, m := range found {
		if got := ssoTestTokenDetail(errors.New(m[1])); (got == SSOTestDetailOther) != expectedOther[m[1]] {
			t.Errorf("%q: detail %q", m[1], got)
		}
	}
	for want, errs := range map[string][]error{
		SSOTestDetailSignature: {jwtv5.ErrTokenSignatureInvalid, jwtv5.ErrTokenUnverifiable, oidc.ErrKeyNotFound, oidc.ErrJWKSUnavailable},
		SSOTestDetailAudience:  {jwtv5.ErrTokenInvalidAudience},
		SSOTestDetailIssuer:    {jwtv5.ErrTokenInvalidIssuer},
		SSOTestDetailExpired:   {jwtv5.ErrTokenExpired, jwtv5.ErrTokenNotValidYet, jwtv5.ErrTokenUsedBeforeIssued},
		SSOTestDetailMalformed: {jwtv5.ErrTokenMalformed, jwtv5.ErrTokenRequiredClaimMissing, oidc.ErrTokenSize},
	} {
		for _, e := range errs {
			if got := ssoTestTokenDetail(fmt.Errorf("id_token: %w", e)); got != want {
				t.Errorf("%v: detail %q, want %q", e, got, want)
			}
		}
	}
}

// A refusal's text names no more than its sentinel, while the test result still
// learns which check failed.
func TestSSOTest_RefusalTextHidesTheCause(t *testing.T) {
	err := error(&federatedRefusal{is: ErrSSOInvalidIDToken, cause: errors.New("id_token: nonce mismatch for secret-value")})
	if err.Error() != ErrSSOInvalidIDToken.Error() || !errors.Is(err, ErrSSOInvalidIDToken) {
		t.Fatalf("text %q", err)
	}
	if reason, detail := ssoTestReasonOf(err); reason != SSOTestReasonInvalidToken || detail != SSOTestDetailNonce {
		t.Fatalf("reason %s, detail %s", reason, detail)
	}
	refused := error(&federatedRefusal{is: ErrSSOExchangeFailed, cause: &tokenEndpointError{code: "invalid_client", cause: errors.New("x")}})
	if reason, _ := ssoTestReasonOf(refused); reason != SSOTestReasonClientRefused {
		t.Fatalf("reason %s", reason)
	}
}
