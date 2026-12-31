package mcpoauth_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// An organization that lists only a wide scope lets a member connect an application
// that asks for the narrower ones: the page shows them as allowed and they are given,
// and nothing wider is.
func TestPolicyCovers_ConsentGivesTheNarrowOnes(t *testing.T) {
	h := newHarness(t)
	user, tenant := h.member(h.tenant, "owner"), shared.MustIDFromString(h.tenant)
	h.policies[h.tenant] = tenantdom.MCPSettings{Scopes: []string{"mcp:read", "mcp:work"}}
	const asked = "mcp:assets.read mcp:findings.comment mcp:findings.read"
	id, oerr := h.svc.StartAuthorization(t.Context(), authorizeQuery(map[string]string{"scope": asked + " mcp:write"}))
	if oerr != nil {
		t.Fatal(oerr)
	}
	view, err := h.svc.ConsentRequest(t.Context(), id, user, tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range view.Scopes {
		if inside := s.Scope != mcpdom.ScopeWrite; s.Granted != inside || s.NotAllowed == inside {
			t.Errorf("the page shows %s as granted=%v not_allowed=%v", s.Scope, s.Granted, s.NotAllowed)
		}
	}
	tok, rerr := h.exchange(h.approve(user, h.tenant, authorizeQuery(map[string]string{"scope": asked + " mcp:write"})), verifier, nil)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if tok.Scope != asked {
		t.Errorf("granted %q, want %q", tok.Scope, asked)
	}
}

// A connection made before the organization listed only a wide scope works again
// while it is active, with what its person agreed to and may do today. One that ended
// stays ended.
func TestPolicyCovers_EarlierConnections(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	connect := func() *mcpoauth.TokenResponse {
		t.Helper()
		h.policies[h.tenant] = tenantdom.MCPSettings{}
		tok, oerr := h.exchange(h.approve(user, h.tenant, authorizeQuery(map[string]string{"scope": "mcp:findings.read mcp:work"})), verifier, nil)
		if oerr != nil {
			t.Fatal(oerr)
		}
		return tok
	}
	grantOf := func(tok *mcpoauth.TokenResponse) string {
		t.Helper()
		p, err := h.principal(tok.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		return p.GrantID
	}
	onlyWrite := tenantdom.MCPSettings{Scopes: []string{"mcp:write"}}

	active := connect()
	h.policies[h.tenant] = onlyWrite
	p, err := h.principal(active.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	want := mcpdom.Permissions([]mcpdom.Scope{mcpdom.ScopeWork})
	if !slices.Equal(p.Permissions, want) {
		t.Errorf("an active connection may use %v, want what its person agreed to and the list covers: %v", p.Permissions, want)
	}
	if !p.RunsAtOnce {
		t.Error("the connection asks first, though neither its person nor the organization switched that on")
	}
	if slices.Contains(p.Permissions, string(permission.FindingsRead)) {
		t.Error("the list names no reading")
	}

	for name, end := range map[string]string{
		"ended by its person or an administrator": `UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1`,
		"expired": `UPDATE mcp_oauth_grants SET created_at = now() - interval '200 days', expires_at = now() - interval '1 day' WHERE id = $1`,
	} {
		tok := connect()
		h.exec(end, grantOf(tok))
		h.policies[h.tenant] = onlyWrite
		if p, err := h.principal(tok.AccessToken); !errors.Is(err, mcpoauth.ErrInvalidToken) {
			t.Errorf("a connection that was %s answers %+v %v", name, p, err)
		}
		if _, oerr := h.refresh(tok.RefreshToken, nil); oerr == nil {
			t.Errorf("a connection that was %s can be refreshed", name)
		}
	}
}
