package unit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const refusalRedirect = "https://app.example.com/auth/sso/callback/entra_id"

// refusalFixture is an organization ("acme") whose Entra ID connection is on.
type refusalFixture struct {
	h       *handler.SSOHandler
	ips     *ssoMockIPRepo
	tenants *ssoMockTenantRepo
	org     *tenant.Tenant
	conn    *identityprovider.IdentityProvider
}

func newRefusalFixture() *refusalFixture {
	f := &refusalFixture{ips: newSSOmockIPRepo(), tenants: newSSOmockTenantRepo(), org: createTestTenant("acme")}
	f.tenants.addTenant(f.org)
	f.conn = createTestProvider(f.org.ID().String(), identityprovider.ProviderEntraID, true)
	f.ips.providers[f.conn.ID()] = f.conn
	svc := newTestSSOService(f.ips, f.tenants, newSSOmockUserRepo(), newSSOmockSessionRepo(), newSSOmockRefreshTokenRepo(), newSSOmockEncryptor())
	f.h = handler.NewSSOHandler(svc, logger.NewNop())
	return f
}

// connectionStates are the reasons an organization's connection cannot be
// used that a visitor must not be able to tell apart.
func connectionStates() map[string]func(*refusalFixture) {
	return map[string]func(*refusalFixture){
		"turned off":           func(f *refusalFixture) { f.conn.SetActive(false) },
		"never configured":     func(f *refusalFixture) { delete(f.ips.providers, f.conn.ID()) },
		"not complete":         func(f *refusalFixture) { f.conn.SetTenantIdentifier("") },
		"unknown organization": func(f *refusalFixture) { delete(f.tenants.slugIndex, "acme") },
	}
}

func (f *refusalFixture) start() *httptest.ResponseRecorder {
	q := url.Values{"org": {"acme"}, "redirect_uri": {refusalRedirect}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/sso/entra_id/authorize?"+q.Encode(), nil)
	req.SetPathValue("provider", "entra_id")
	rec := httptest.NewRecorder()
	f.h.Authorize(rec, req)
	return rec
}

func assertNotConfigured(t *testing.T, name string, rec *httptest.ResponseRecorder, first **httptest.ResponseRecorder) {
	t.Helper()
	var body struct{ Code, Message string }
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: %v in %s", name, err, rec.Body)
	}
	if rec.Code != http.StatusNotFound || body.Code != "SSO_NOT_CONFIGURED" {
		t.Errorf("%s: %d %s, want 404 SSO_NOT_CONFIGURED", name, rec.Code, body.Code)
	}
	if *first == nil {
		*first = rec
		return
	}
	if rec.Code != (*first).Code || rec.Body.String() != (*first).Body.String() || !reflect.DeepEqual(rec.Header(), (*first).Header()) {
		t.Errorf("%s answers differently:\n%d %v %s\n%d %v %s", name,
			rec.Code, rec.Header(), rec.Body, (*first).Code, (*first).Header(), (*first).Body)
	}
}

// A connection that cannot be used gets one answer at the start of a sign-in.
func TestSSOConnectionRefusal_SameAnswerAtTheStart(t *testing.T) {
	var first *httptest.ResponseRecorder
	for name, state := range connectionStates() {
		f := newRefusalFixture()
		if rec := f.start(); rec.Code != http.StatusOK {
			t.Fatalf("a connection that is on answered %d %s", rec.Code, rec.Body)
		}
		state(f)
		assertNotConfigured(t, name, f.start(), &first)
	}
}

// The same when it stops being usable while the person is at the provider.
func TestSSOConnectionRefusal_SameAnswerAtTheCallback(t *testing.T) {
	var first *httptest.ResponseRecorder
	for name, state := range connectionStates() {
		f := newRefusalFixture()
		var started struct {
			State          string `json:"state"`
			BrowserBinding string `json:"browser_binding"`
		}
		if err := json.Unmarshal(f.start().Body.Bytes(), &started); err != nil || started.State == "" {
			t.Fatalf("start: %v %+v", err, started)
		}
		state(f)
		in, _ := json.Marshal(map[string]string{
			"code": "c", "state": started.State, "redirect_uri": refusalRedirect, "browser_binding": started.BrowserBinding,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/entra_id/callback", strings.NewReader(string(in)))
		req.SetPathValue("provider", "entra_id")
		rec := httptest.NewRecorder()
		f.h.Callback(rec, req)
		assertNotConfigured(t, name, rec, &first)
	}
}
