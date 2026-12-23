package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSAMLRequestCookieCarriesForceAuthn(t *testing.T) {
	for _, forced := range []bool{true, false} {
		id, got := parseSAMLRequestCookie(samlRequestCookieValue("id-123", forced))
		if id != "id-123" || got != forced {
			t.Fatalf("forced=%v: round trip gave %q %v", forced, id, got)
		}
	}
	for v, want := range map[string]bool{"true": true, "1": true, "": false, "yes": false, "false": false} {
		if isTrueParam(v) != want {
			t.Fatalf("isTrueParam(%q) != %v", v, want)
		}
	}
}

// Only a real AuthnRequest ID binds the response: a missing cookie, an empty
// one, or one holding only the ForceAuthn marker yields no ID, so a response
// that answers no request is refused.
func TestSAMLRequestIDsFromCookie(t *testing.T) {
	req := func(value string, set bool) *http.Request {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/auth/saml/acme/acs", nil)
		if set {
			r.AddCookie(&http.Cookie{Name: samlRequestCookieName("acme"), Value: value})
		}
		return r
	}
	for name, r := range map[string]*http.Request{
		"no cookie":   req("", false),
		"marker only": req(samlForcedSuffix, true),
		"other org cookie": func() *http.Request {
			r := req("", false)
			r.AddCookie(&http.Cookie{Name: samlRequestCookieName("other"), Value: "id-1"})
			return r
		}(),
	} {
		if ids, forced := samlRequestIDsFromCookie(r, "acme"); ids != nil || forced {
			t.Fatalf("%s: got %v %v, want no request ID", name, ids, forced)
		}
	}
	ids, forced := samlRequestIDsFromCookie(req(samlRequestCookieValue("id-1", true), true), "acme")
	if len(ids) != 1 || ids[0] != "id-1" || !forced {
		t.Fatalf("got %v %v", ids, forced)
	}
}

// A sign-in started from an invitation comes back to the invitation page. The
// request only says that it came from one: the page is fixed, so a crafted
// link cannot choose where the browser goes.
func TestSAMLLogin_ReturnsToTheInvitation(t *testing.T) {
	h := newSAMLURLHandler(t, samlTestPublicURL)
	for query, want := range map[string]string{
		"":                                  "https://app.example.com",
		"?return=invitation":                "https://app.example.com/invitations",
		"?return=invitation&reauth=1":       "https://app.example.com/invitations",
		"?return=https://evil.example":      "https://app.example.com",
		"?return=/invitations@evil.example": "https://app.example.com",
		"?return=//evil.example/x&return=invitation": "https://app.example.com",
	} {
		w := httptest.NewRecorder()
		h.Login(w, hostileSAMLRequest(t, http.MethodGet, "/api/v1/auth/saml/acme/login"+query, nil))
		var cookie *http.Cookie
		for _, c := range w.Result().Cookies() {
			if c.Name == samlRequestCookieName("acme") {
				cookie = c
			}
		}
		if cookie == nil {
			t.Fatalf("%q: no request cookie (status %d)", query, w.Code)
		}
		r := hostileSAMLRequest(t, http.MethodPost, "/api/v1/auth/saml/acme/acs?return=invitation", nil)
		r.AddCookie(cookie)
		// The marker never becomes part of the request ID the response is bound to.
		ids, forced := samlRequestIDsFromCookie(r, "acme")
		if len(ids) != 1 || strings.Contains(ids[0], ".") || forced != strings.Contains(query, "reauth") {
			t.Fatalf("%q: ids %v, forced %v", query, ids, forced)
		}
		if got := h.landingURL(r, "acme"); got != want {
			t.Errorf("%q: lands on %q, want %q", query, got, want)
		}
	}
	// No cookie, or another organization's: the usual landing.
	r := hostileSAMLRequest(t, http.MethodPost, "/api/v1/auth/saml/acme/acs", nil)
	r.AddCookie(&http.Cookie{Name: samlRequestCookieName("other"), Value: "id-1" + samlInvitationSuffix})
	if got := h.landingURL(r, "acme"); got != "https://app.example.com" {
		t.Errorf("another organization's cookie: lands on %q", got)
	}
	for _, only := range []string{samlInvitationSuffix, samlForcedSuffix + samlInvitationSuffix} {
		r := hostileSAMLRequest(t, http.MethodPost, "/api/v1/auth/saml/acme/acs", nil)
		r.AddCookie(&http.Cookie{Name: samlRequestCookieName("acme"), Value: only})
		if ids, _ := samlRequestIDsFromCookie(r, "acme"); ids != nil {
			t.Errorf("marker only %q: got request ID %v", only, ids)
		}
	}
}
