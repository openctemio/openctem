package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type enteredByOrganization struct{}

func (enteredByOrganization) AddressEnteredByOrganization(context.Context, shared.ID, string) (bool, error) {
	return true, nil
}

func samlHandlerWithLeavingPage(t *testing.T) *SAMLHandler {
	t.Helper()
	h := newSAMLURLHandler(t, samlTestPublicURL)
	h.svc.SetLeavingGate(auth.NewLeavingGate([]byte("0123456789abcdef0123456789abcdef"), enteredByOrganization{}))
	return h
}

// No address of the sign-in start leads past the page, whatever it carries.
func TestSAMLLeavingPage_NoLinkSkipsIt(t *testing.T) {
	h := samlHandlerWithLeavingPage(t)
	for query, want := range map[string]string{
		"":                                  "/leave?connection=acme",
		"?confirmed=true&confirmed=1":       "/leave?connection=acme",
		"?reauth=1":                         "/leave?connection=acme&reauth=1",
		"?return=invitation":                "/leave?connection=acme&return=invitation",
		"?return=https://evil.example&x=//": "/leave?connection=acme",
		"?org=acme":                         "/leave?connection=acme&org=acme",
		"?org=a%26connection%3Db":           "/leave?connection=acme&org=a%26connection%3Db",
		"?org=" + strings.Repeat("a", 101):  "/leave?connection=acme",
	} {
		w := httptest.NewRecorder()
		h.Login(w, hostileSAMLRequest(t, http.MethodGet, "/api/v1/auth/saml/acme/login"+query, nil))
		if got := w.Header().Get("Location"); w.Code != http.StatusFound || got != "https://app.example.com"+want {
			t.Errorf("%q: %d to %q, want %q", query, w.Code, got, want)
		}
		if cookies := w.Result().Cookies(); len(cookies) != 0 {
			t.Errorf("%q: a sign-in started before the page: %v", query, cookies)
		}
	}
}

func TestSAMLLeavingPage_ContinueStartsTheSignIn(t *testing.T) {
	h := samlHandlerWithLeavingPage(t)
	post := func(query, body string) (*httptest.ResponseRecorder, samlLoginResponse) {
		w := httptest.NewRecorder()
		h.StartLogin(w, hostileSAMLRequest(t, http.MethodPost, "/api/v1/auth/saml/acme/login"+query, strings.NewReader(body)))
		var res samlLoginResponse
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		return w, res
	}
	w, res := post("", `{}`)
	if res.Leave == nil || res.Leave.Host != "idp.example.org" || res.Leave.Organization != "" || res.URL != "" || len(w.Result().Cookies()) != 0 {
		t.Fatalf("before Continue: %d %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("the answer may be cached")
	}

	w, res = post("?reauth=1&return=invitation", `{"confirmed":true}`)
	if res.Leave != nil || !strings.HasPrefix(res.URL, "https://idp.example.org/sso?") {
		t.Fatalf("Continue: %d %s", w.Code, w.Body)
	}
	got := map[string]*http.Cookie{}
	for _, c := range w.Result().Cookies() {
		got[c.Name] = c
	}
	attempt, tracking := got[samlLeavingCookie], got[samlRequestCookieName("acme")]
	if attempt == nil || tracking == nil || got[leftCookie] != nil {
		t.Fatalf("cookies %v", got)
	}
	// The answer comes back in a cross-site POST.
	if !attempt.HttpOnly || !attempt.Secure || attempt.SameSite != http.SameSiteNoneMode || attempt.Path != "/" || attempt.MaxAge <= 0 || attempt.MaxAge > 600 {
		t.Errorf("attempt cookie %+v", attempt)
	}
	if !strings.HasSuffix(tracking.Value, samlForcedSuffix+samlInvitationSuffix) {
		t.Errorf("tracking cookie %q lost the way back", tracking.Value)
	}
}

// The answer to a first visit holds no display name, only the short name the
// person came with, and that only when it is this organization's.
func TestSAMLLeavingPage_FirstVisitNamesNobody(t *testing.T) {
	h := samlHandlerWithLeavingPage(t)
	for query, want := range map[string]string{
		"": "", "?org=acme": "acme", "?org=globex": "", "?org=no-such-organization": "",
	} {
		w := httptest.NewRecorder()
		h.StartLogin(w, hostileSAMLRequest(t, http.MethodPost, "/api/v1/auth/saml/acme/login"+query, strings.NewReader(`{}`)))
		var res samlLoginResponse
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || res.Leave == nil {
			t.Fatalf("%q: %d %s", query, w.Code, w.Body)
		}
		if res.Leave.Organization != want || strings.Contains(w.Body.String(), "Acme") {
			t.Errorf("%q: %s, want the name %q", query, w.Body, want)
		}
	}
}

// An unknown and a switched-off connection are one answer, and name nobody.
func TestSAMLLeavingPage_UnknownConnection(t *testing.T) {
	h := samlHandlerWithLeavingPage(t)
	h.svc = auth.NewSAMLService(samlURLProviderRepo{}, samlURLTenantRepo{}, nil, h.logger)
	w := httptest.NewRecorder()
	h.StartLogin(w, hostileSAMLRequest(t, http.MethodPost, "/api/v1/auth/saml/acme/login", strings.NewReader(`{"confirmed":true}`)))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "SAML_FAILED") || strings.Contains(w.Body.String(), "Acme") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// A refused answer keeps nothing: the page is shown again next time.
func TestSAMLLeavingPage_RefusedAnswerKeepsNothing(t *testing.T) {
	h := samlHandlerWithLeavingPage(t)
	r := hostileSAMLRequest(t, http.MethodPost, "/api/v1/auth/saml/acme/acs", strings.NewReader("SAMLResponse=x"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: samlLeavingCookie, Value: "1.x"})
	w := httptest.NewRecorder()
	h.ACS(w, r)
	cleared := false
	for _, c := range w.Result().Cookies() {
		if c.Name == leftCookie {
			t.Errorf("kept %+v", c)
		}
		cleared = cleared || c.Name == samlLeavingCookie && c.MaxAge < 0
	}
	if !cleared {
		t.Error("the attempt cookie stays after its answer")
	}
}
