package mcpoauth_test

import (
	"context"
	"net/url"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// offeredAsk is what an application asks for when it follows the challenge.
func offeredAsk() string { return mcpoauthdom.Join(mcpoauthdom.OfferedScopes()) }

func (h *harness) offeredGrants(user shared.ID) int {
	h.t.Helper()
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM mcp_oauth_grants WHERE user_id = $1`, user.String()).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// allowPreselected presses Allow on the page as it was shown.
func (h *harness) allowPreselected(id, user shared.ID, view *mcpoauth.ConsentView) *mcpoauth.TokenResponse {
	h.t.Helper()
	choice := mcpoauth.Choice{Level: view.AccessLevel}
	if view.WideReadAvailable {
		choice.WideRead = &view.WideRead
	}
	to, err := h.svc.ApproveChoice(context.Background(), id, user, shared.MustIDFromString(h.tenant),
		choice, mcpoauth.Actor{})
	if err != nil {
		h.t.Fatal(err)
	}
	u, _ := url.Parse(to)
	tok, oerr := h.exchange(u.Query().Get("code"), verifier, nil)
	if oerr != nil {
		h.t.Fatal(oerr)
	}
	return tok
}

// An application that names no scope is asked for the offered ones.
func TestAuthorize_NoScope_Browser_OffersWork(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	id, view := h.consent(user, h.tenant, "")
	var asked []mcpoauthdom.Scope
	for _, s := range view.Scopes {
		asked = append(asked, s.Scope)
	}
	if !slices.Equal(asked, mcpoauthdom.OfferedScopes()) {
		t.Fatalf("asked %v, want %v", asked, mcpoauthdom.OfferedScopes())
	}
	if view.AccessLevel != mcpoauth.AccessAll {
		t.Fatalf("a known application starts at %q", view.AccessLevel)
	}
	if n := h.offeredGrants(user); n != 0 {
		t.Fatalf("%d grants before Allow", n)
	}
	tok := h.allowPreselected(id, user, view)
	if !slices.Contains(mustScopes(t, tok.Scope), mcpoauthdom.ScopeWrite) {
		t.Fatalf("the connection has %q, no work", tok.Scope)
	}
}

func mustScopes(t *testing.T, raw string) []mcpoauthdom.Scope {
	t.Helper()
	s, err := mcpoauthdom.ParseScopes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A terminal that names nothing still only reads.
func TestAuthorize_NoScope_Device_ReadsOnly(t *testing.T) {
	h := newHarness(t)
	_, oerr := h.svc.StartDeviceAuthorization(context.Background(), url.Values{
		"client_id": {mcpoauthdom.DeviceClientID}, "resource": {resource},
	}, mcpoauth.Actor{IP: "203.0.113.87"})
	if oerr != nil {
		t.Fatal(oerr)
	}
	var writes int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM mcp_oauth_requests WHERE requester_ip = '203.0.113.87' AND 'mcp:write' = ANY(scopes)`).Scan(&writes); err != nil || writes != 0 {
		t.Fatalf("terminal request asks for work: %d %v", writes, err)
	}
}

// offline_access is a refresh wish many applications send: a refresh token is
// issued anyway, so it is dropped. Any other unknown scope is still refused.
func TestAuthorize_OfflineAccessIgnored_OtherUnknownRefused(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	for _, ask := range []string{"offline_access mcp:read", "offline_access"} {
		_, view := h.consent(user, h.tenant, ask)
		for _, s := range view.Scopes {
			if !mcpoauthdom.Known(s.Scope) {
				t.Errorf("%q: the page shows %s", ask, s.Scope)
			}
		}
	}
	_, aerr := h.svc.StartAuthorization(context.Background(), authorizeQuery(map[string]string{"scope": "offline_access mcp:admin"}))
	if aerr == nil || aerr.Code != "invalid_scope" {
		t.Fatalf("unknown scope: %v", aerr)
	}
}

// An application nobody vouches for starts at reading, and pressing Allow
// there gives no work.
func TestConsent_UnverifiedStartsReadOnly(t *testing.T) {
	h := newHarness(t)
	h.svc = h.withTrustedHosts(nil)
	h.policies[h.tenant] = tenantdom.MCPSettings{AnyClient: true}
	user := h.member(h.tenant, "owner")
	id, view := h.consent(user, h.tenant, offeredAsk())
	if view.Verified || view.AccessLevel != mcpoauth.AccessRead {
		t.Fatalf("verified %v, starts at %q", view.Verified, view.AccessLevel)
	}
	tok := h.allowPreselected(id, user, view)
	for _, s := range mustScopes(t, tok.Scope) {
		if mcpoauthdom.IsWrite(s) {
			t.Errorf("read only gave %s", s)
		}
	}
}

// A viewer connects and reads; there is no work to choose or to get.
func TestConsent_ViewerHasNoWorkLevel(t *testing.T) {
	h := newHarness(t)
	held := permission.ToStrings(permission.GetPermissionsForRole(tenantdom.RoleViewer))
	user := h.member(h.tenant, "viewer", held...)
	id, view := h.consent(user, h.tenant, offeredAsk())
	if len(view.AccessLevels) != 0 {
		t.Fatalf("levels %v", view.AccessLevels)
	}
	tok := h.allowPreselected(id, user, view)
	for _, s := range mustScopes(t, tok.Scope) {
		if mcpoauthdom.IsWrite(s) {
			t.Errorf("a viewer got %s", s)
		}
	}
}

// An organization that offers reading only still gets a read-only connection
// from an application that asks for everything offered.
func TestConsent_PolicyScopeListStillLimits(t *testing.T) {
	h := newHarness(t)
	h.policies[h.tenant] = tenantdom.MCPSettings{Scopes: []string{"mcp:read"}}
	user := h.member(h.tenant, "owner")
	id, view := h.consent(user, h.tenant, offeredAsk())
	if len(view.AccessLevels) != 0 {
		t.Fatalf("levels %v", view.AccessLevels)
	}
	if tok := h.allowPreselected(id, user, view); tok.Scope != mcpoauthdom.Join(mcpoauthdom.ReadScopes()) {
		t.Fatalf("the connection has %q, want reading only: mcp:read and what is inside it", tok.Scope)
	}
}

// A connection made with reading only does not grow by a renewal.
func TestRefresh_OldReadGrantStaysReadOnly(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	ask := mcpoauthdom.Join(mcpoauthdom.ReadScopes())
	tok, oerr := h.exchange(h.approve(user, h.tenant, authorizeQuery(map[string]string{"scope": ask})), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	next, oerr := h.refresh(tok.RefreshToken, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if next.Scope != tok.Scope {
		t.Errorf("renewed to %q, want %q", next.Scope, tok.Scope)
	}
	if _, oerr := h.refresh(next.RefreshToken, map[string]string{"scope": offeredAsk()}); oerr == nil {
		t.Error("a renewal got work")
	}
}
