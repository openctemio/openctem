package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type ssoTestTenants struct {
	tenantdom.Repository
	t *tenantdom.Tenant
}

func (r ssoTestTenants) GetByID(_ context.Context, id shared.ID) (*tenantdom.Tenant, error) {
	if id == r.t.ID() {
		return r.t, nil
	}
	return nil, shared.ErrNotFound
}

type noProviders struct{ identityprovider.Repository }

func (noProviders) GetByTenantAndProvider(context.Context, string, identityprovider.Provider) (*identityprovider.IdentityProvider, error) {
	return nil, identityprovider.ErrNotFound
}

const ssoTestSecretValue = "s3cret-value"

func newSSOTestHandler(t *testing.T) (*SSOHandler, *tenantdom.Tenant) {
	t.Helper()
	tn, err := tenantdom.NewTenant("Acme", "acme", shared.NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	svc := auth.NewSSOService(noProviders{}, ssoTestTenants{t: tn}, nil, nil, nil, crypto.NewNoOpEncryptor(),
		config.AuthConfig{JWTSecret: "0123456789abcdef0123456789abcdef", AllowedRedirectURIs: []string{"https://app.example.com"}}, logger.NewNop())
	h := NewSSOHandler(svc, logger.NewNop())
	h.SetAppURL("https://app.example.com/")
	return h, tn
}

func asSSOTestAdmin(r *http.Request, tenantID shared.ID, a *admin.AdminUser) *http.Request {
	ctx := context.WithValue(r.Context(), middleware.TenantIDKey, tenantID.String())
	if a != nil {
		ctx = context.WithValue(ctx, middleware.AdminUserKey, a)
	}
	return r.WithContext(ctx)
}

func ssoTestPost(path, body string) *http.Request {
	return httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
}

// The console starts a test, the app's server opens it, a refusal at the
// provider is recorded: no answer holds the secret and none sets a cookie.
func TestSSOTestHandler_RoundTrip(t *testing.T) {
	h, tn := newSSOTestHandler(t)
	a := newSSOTestAdmin(t)
	body := `{"provider":"okta","client_id":"client","client_secret":"` + ssoTestSecretValue + `","tenant_identifier":"https://example.okta.com"}`
	var seen strings.Builder
	do := func(f http.HandlerFunc, r *http.Request, want int, out any) {
		t.Helper()
		w := httptest.NewRecorder()
		f(w, r)
		if w.Code != want {
			t.Fatalf("%s: status %d, want %d: %s", r.URL.Path, w.Code, want, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 {
			t.Fatalf("%s set a cookie", r.URL.Path)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s may be cached", r.URL.Path)
		}
		seen.WriteString(w.Body.String())
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}

	var start auth.SSOTestStart
	do(h.StartTest, asSSOTestAdmin(ssoTestPost("/start", body), tn.ID(), a), http.StatusCreated, &start)
	if start.URL != "https://app.example.com/api/v1/auth/sso-test/okta" {
		t.Fatalf("url = %q", start.URL)
	}
	begin := testForm("okta", start.Token)
	w := httptest.NewRecorder()
	h.TestLogin(w, begin)
	seen.WriteString(w.Header().Get("Location"))
	u, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusSeeOther || err != nil || u.Host != "example.okta.com" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("test form: %d to %q (%v)", w.Code, w.Header().Get("Location"), err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode ||
		cookies[0].Path != "/api/v1/auth/sso-test" || cookies[0].Value == "" {
		t.Fatalf("binding cookie = %+v", cookies)
	}

	back := testAnswer("okta", url.Values{"state": {u.Query().Get("state")}, "error": {"access_denied"}, "error_description": {"<script>"}})
	back.AddCookie(cookies[0])
	w = httptest.NewRecorder()
	h.TestCallback(w, back)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "test finished") || strings.Contains(w.Body.String(), "script") {
		t.Fatalf("callback: %d %s", w.Code, w.Body.String())
	}
	if c := w.Result().Cookies(); len(c) != 1 || c[0].Name != cookies[0].Name || c[0].MaxAge >= 0 {
		t.Fatalf("the callback may only clear its own cookie: %+v", c)
	}

	read := asSSOTestAdmin(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/result", nil), tn.ID(), a)
	read.SetPathValue("test_id", start.TestID)
	var res auth.SSOTestResult
	do(h.TestResult, read, http.StatusOK, &res)
	if res.Status != auth.SSOTestFailed || res.Reason != auth.SSOTestReasonProviderRefused || res.Detail != "access_denied" {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(seen.String(), ssoTestSecretValue) {
		t.Fatal("an answer holds the client secret")
	}

	// Another organization reads nothing.
	other := asSSOTestAdmin(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/result", nil), shared.NewID(), a)
	other.SetPathValue("test_id", start.TestID)
	w = httptest.NewRecorder()
	h.TestResult(w, other)
	if w.Code != http.StatusNotFound {
		t.Fatalf("another organization: %d, want 404", w.Code)
	}
}

func TestSSOTestHandler_Refusals(t *testing.T) {
	h, tn := newSSOTestHandler(t)
	a := newSSOTestAdmin(t)
	okta := func(extra string) string {
		return `{"provider":"okta","client_id":"client","tenant_identifier":"https://example.okta.com"` + extra + `}`
	}
	secret := `,"client_secret":"` + ssoTestSecretValue + `"`
	for name, c := range map[string]struct {
		r    *http.Request
		app  string
		want int
	}{
		"no console session":   {asSSOTestAdmin(ssoTestPost("/start", okta(secret)), tn.ID(), nil), "https://app.example.com", http.StatusUnauthorized},
		"no secret anywhere":   {asSSOTestAdmin(ssoTestPost("/start", okta("")), tn.ID(), a), "https://app.example.com", http.StatusBadRequest},
		"unknown organization": {asSSOTestAdmin(ssoTestPost("/start", okta(secret)), shared.NewID(), a), "https://app.example.com", http.StatusNotFound},
		"no app address":       {asSSOTestAdmin(ssoTestPost("/start", okta(secret)), tn.ID(), a), "", http.StatusConflict},
		"another app address":  {asSSOTestAdmin(ssoTestPost("/start", okta(secret)), tn.ID(), a), "https://other.example.com", http.StatusConflict},
		"not JSON":             {asSSOTestAdmin(ssoTestPost("/start", "x"), tn.ID(), a), "https://app.example.com", http.StatusBadRequest},
	} {
		h.SetAppURL(c.app)
		w := httptest.NewRecorder()
		h.StartTest(w, c.r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.want, w.Body.String())
		}
		if strings.Contains(w.Body.String(), ssoTestSecretValue) {
			t.Errorf("%s: the answer holds the secret", name)
		}
	}
	h.SetAppURL("https://app.example.com")
	for name, f := range map[string]func(http.ResponseWriter){
		"made-up token": func(w http.ResponseWriter) { h.TestLogin(w, testForm("okta", "made-up")) },
		"no token":      func(w http.ResponseWriter) { h.TestLogin(w, testForm("okta", "")) },
		"made-up state": func(w http.ResponseWriter) {
			h.TestCallback(w, testAnswer("okta", url.Values{"state": {"test.made-up"}, "code": {"c"}}))
		},
		"state of a sign-in": func(w http.ResponseWriter) {
			h.TestCallback(w, testAnswer("okta", url.Values{"state": {"abc.def"}, "code": {"c"}}))
		},
	} {
		w := httptest.NewRecorder()
		f(w)
		if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), "not valid") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
}

func testForm(provider, token string) *http.Request {
	r := ssoTestPost("/api/v1/auth/sso-test/"+provider, url.Values{"token": {token}}.Encode())
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("provider", provider)
	return r
}

func testAnswer(provider string, q url.Values) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/auth/sso-test/"+provider+"/callback?"+q.Encode(), nil)
	r.SetPathValue("provider", provider)
	return r
}

func newSSOTestAdmin(t *testing.T) *admin.AdminUser {
	t.Helper()
	a, err := admin.NewAdminUser("root@example.com", "Root", admin.AdminRoleSuperAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
