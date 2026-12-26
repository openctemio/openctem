package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeRefusalActions struct {
	tenant    shared.ID
	refusalID shared.ID
	configs   []cirun.TrustConfig
	notFit    bool
	// unreadable: the refusals before verification cannot be read.
	unreadable bool
}

func (f *fakeRefusalActions) UnverifiedRefusals(_ context.Context, tenantID shared.ID) ([]cirun.UnverifiedRefusal, []cirun.TrustConfig, error) {
	f.tenant = tenantID
	return []cirun.UnverifiedRefusal{{Issuer: "https://gitlab.example.com/", Reason: cirunapp.UnverifiedNotVerified, Cause: cirunapp.VerifyCauseAudience, LastSeen: time.Now(), Count: 3,
		Audience: "https://scan.example.com", Repository: "acme/api"},
		{Issuer: "https://gitlab.example.com", Reason: cirunapp.UnverifiedNotVerified, Cause: cirunapp.VerifyCauseSignature, Count: 9,
			Audience: "made-up", Repository: "made-up/too"},
		{Issuer: "", Reason: cirunapp.UnverifiedKeysUnavailable, Cause: cirunapp.IssuerCauseBlockedAddress, Count: 1}}, f.configs, nil
}

func (f *fakeRefusalActions) UnverifiedRefusalsIfAny(ctx context.Context, tenantID shared.ID) ([]cirun.UnverifiedRefusal, []cirun.TrustConfig, error) {
	if f.unreadable {
		return nil, nil, errors.New("store is down")
	}
	return f.UnverifiedRefusals(ctx, tenantID)
}

func (f *fakeRefusalActions) AllowInTrustConfig(_ context.Context, tenantID, id, refusalID shared.ID, _ cirunapp.Actor) (*cirun.TrustConfig, cirunapp.Allowed, bool, error) {
	f.tenant, f.refusalID = tenantID, refusalID
	if f.notFit {
		return nil, cirunapp.Allowed{}, false, cirunapp.ErrAllowNotApplicable
	}
	return &cirun.TrustConfig{ID: id, TenantID: tenantID, Name: "gl", Provider: cirun.ProviderGitLab},
		cirunapp.Allowed{Kind: cirunapp.AllowRef, Value: "release"}, true, nil
}

// The tenant comes from the session; the unverified list carries the
// nearest configured issuer and the cause class, never more.
func TestCIListUnverifiedRefusals(t *testing.T) {
	tenant := shared.NewID()
	h := NewCIAdminHandler(nil, nil, logger.NewNop())
	w := httptest.NewRecorder()
	h.ListUnverifiedRefusals(w, tenantRequest(http.MethodGet, "/", "", tenant))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unwired: %d", w.Code)
	}
	cfgID := shared.NewID()
	f := &fakeRefusalActions{configs: []cirun.TrustConfig{{ID: cfgID, Name: "gl", Provider: cirun.ProviderGitLab, Issuer: "https://gitlab.example.com",
		Audience: cirun.DefaultAudience(tenant), Enabled: true}}}
	h.SetRefusalActions(f)
	w = httptest.NewRecorder()
	h.ListUnverifiedRefusals(w, tenantRequest(http.MethodGet, "/", "", tenant))
	body := w.Body.String()
	if w.Code != http.StatusOK || f.tenant != tenant {
		t.Fatalf("list: %d %s", w.Code, body)
	}
	// The page takes the audience from the connection: this list, which needs
	// another permission, never holds one.
	if strings.Contains(body, "openctem:tenant:") {
		t.Errorf("the list shows an audience: %s", body)
	}
	if strings.Contains(body, "made-up") {
		t.Errorf("the list shows the text of a token nobody signed: %s", body)
	}
	for _, want := range []string{`"token_audience":"https://scan.example.com","token_repository":"acme/api"`, `"cause":"audience","signed":true`, `"cause":"signature","signed":false`, `"nearest_issuer":"https://gitlab.example.com"`, `"difference":"trailing_slash"`,
		`"cause":"blocked_address"`, `"configured_issuers":[{"config_id":"` + cfgID.String()} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s: %s", want, body)
		}
	}
}

// The refused exchanges carry those refused before verification too, the same
// as their own list, so a page reads both at once. When they cannot be read
// the answer is an error, never "nothing refused".
func TestCIListTokenRefusals_CarriesTheUnverified(t *testing.T) {
	tenant, used := shared.NewID(), time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	h := NewCIAdminHandler(nil, nil, logger.NewNop())
	h.SetRefusalService(&fakeRefusals{})
	f := &fakeRefusalActions{configs: []cirun.TrustConfig{{ID: shared.NewID(), Name: "gl", Provider: cirun.ProviderGitLab,
		Issuer: "https://gitlab.example.com", Audience: cirun.DefaultAudience(tenant), Enabled: true, LastUsedAt: &used}}}
	h.SetRefusalActions(f)
	w := httptest.NewRecorder()
	h.ListTokenRefusals(w, ciRequest("/api/v1/ci/trust-refusals", tenant, permission.CIRead, permission.CIWrite))
	var both struct {
		Data       []CITokenRefusalResponse
		Unverified *CIUnverifiedRefusalsResponse
	}
	if err := json.Unmarshal(w.Body.Bytes(), &both); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%d %v %s", w.Code, err, w.Body.String())
	}
	if len(both.Data) != 2 || both.Unverified == nil || len(both.Unverified.Data) != 3 || f.tenant != tenant {
		t.Fatalf("not both: %s", w.Body.String())
	}
	if u := both.Unverified.Data[0]; !u.Signed || u.Cause != cirunapp.VerifyCauseAudience || u.Count != 3 {
		t.Errorf("the refusal reads %+v", u)
	}
	if c := both.Unverified.ConfiguredIssuers; len(c) != 1 || c[0].LastUsedAt == nil || !c[0].LastUsedAt.Equal(used) {
		t.Errorf("the connection reads %+v, want its last accepted job", c)
	}
	if strings.Contains(w.Body.String(), "openctem:tenant:") {
		t.Errorf("the answer shows an audience: %s", w.Body.String())
	}
	f.unreadable = true
	w = httptest.NewRecorder()
	h.ListTokenRefusals(w, tenantRequest(http.MethodGet, "/api/v1/ci/trust-refusals", "", tenant))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "store is down") {
		t.Errorf("unreadable: %d %s", w.Code, w.Body.String())
	}
}

func ciRequest(target string, tenant shared.ID, perms ...permission.Permission) *http.Request {
	names := make([]string, 0, len(perms))
	for _, p := range perms {
		names = append(names, p.String())
	}
	r := tenantRequest(http.MethodGet, target, "", tenant)
	return r.WithContext(context.WithValue(r.Context(), middleware.FetchedPermissionsKey, names))
}

// The refusals need the right to change CI, the connections the right to read
// it. Somebody with only the first gets from either address what the list of
// its own always gave: the connections' names and addresses, not when they
// were used, no audience, no rules.
func TestCIListTokenRefusals_NoMoreThanTheListOfItsOwn(t *testing.T) {
	tenant, used := shared.NewID(), time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	h := NewCIAdminHandler(nil, nil, logger.NewNop())
	h.SetRefusalService(&fakeRefusals{})
	h.SetRefusalActions(&fakeRefusalActions{configs: []cirun.TrustConfig{{ID: shared.NewID(), Name: "gl", Provider: cirun.ProviderGitLab,
		Issuer: "https://gitlab.example.com", Audience: "https://scan.example.com/own", Enabled: true, LastUsedAt: &used,
		Rules: cirun.Rules{Owners: []string{"secret-group"}}}}})
	read := func(list http.HandlerFunc, perms ...permission.Permission) string {
		w := httptest.NewRecorder()
		list(w, ciRequest("/", tenant, perms...))
		if w.Code != http.StatusOK {
			t.Fatalf("list: %d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	for name, list := range map[string]http.HandlerFunc{"with the refusals": h.ListTokenRefusals, "its own list": h.ListUnverifiedRefusals} {
		body := read(list, permission.CIWrite)
		if !strings.Contains(body, `"configured_issuers":[{"config_id":`) {
			t.Errorf("%s: no connection to compare: %s", name, body)
		}
		// The connection's audience; the refused token's own one is theirs to see.
		for _, more := range []string{"last_used_at", "scan.example.com/own", "secret-group"} {
			if strings.Contains(body, more) {
				t.Errorf("%s: shows %s without the right to read connections: %s", name, more, body)
			}
		}
		if !strings.Contains(read(list, permission.CIWrite, permission.CIRead), `"last_used_at":"2026-12-03T08:00:00Z"`) {
			t.Errorf("%s: no last accepted job for somebody who may read connections", name)
		}
	}
}

// The one-click fix names a refusal, never a value: a free-text kind or
// value is refused, the tenant comes from the session, and a refusal the
// configuration cannot take answers 400.
func TestCIAllowInTrustConfig(t *testing.T) {
	tenant, id, refusal := shared.NewID(), shared.NewID(), shared.NewID()
	h := NewCIAdminHandler(nil, nil, logger.NewNop())
	f := &fakeRefusalActions{}
	h.SetRefusalActions(f)
	call := func(body string) *httptest.ResponseRecorder {
		r := tenantRequest(http.MethodPost, "/", body, tenant)
		r.SetPathValue("id", id.String())
		w := httptest.NewRecorder()
		h.AllowInTrustConfig(w, r)
		return w
	}
	for _, body := range []string{`{"kind":"ref","value":"release"}`, `{"refusal_id":"x"}`,
		`{"refusal_id":"` + refusal.String() + `","value":"evil"}`} {
		if w := call(body); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body.String())
		}
	}
	w := call(`{"refusal_id":"` + refusal.String() + `"}`)
	if w.Code != http.StatusOK || f.tenant != tenant || f.refusalID != refusal ||
		!strings.Contains(w.Body.String(), `"changed":true`) || !strings.Contains(w.Body.String(), `"value":"release"`) {
		t.Fatalf("allow: %d %s", w.Code, w.Body.String())
	}
	f.notFit = true
	if w := call(`{"refusal_id":"` + refusal.String() + `"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("refusal the configuration cannot take: %d %s", w.Code, w.Body.String())
	}
}
