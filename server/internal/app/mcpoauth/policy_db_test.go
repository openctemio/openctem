package mcpoauth_test

// The organization MCP policy (RFC-062 §8) over a migrated database: it is
// applied at consent, at code redemption, at refresh and on every request.

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func TestPolicyDisabledStopsEverything(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	tok, oerr := h.exchange(h.approve(user, h.tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	h.policies[h.tenant] = tenantdom.MCPSettings{Disabled: true}
	if _, err := h.principal(tok.AccessToken); err == nil {
		t.Fatal("token works while MCP is off for the organization")
	}
	if _, oerr := h.refresh(tok.RefreshToken, nil); oerr == nil {
		t.Fatal("refresh works while MCP is off")
	}
	ctx := context.Background()
	id, _ := h.svc.StartAuthorization(ctx, authorizeQuery(nil))
	view, err := h.svc.ConsentRequest(ctx, id, user, shared.MustIDFromString(h.tenant))
	if err != nil || view.Blocked != mcpoauth.BlockedMCPDisabled {
		t.Fatalf("consent view %+v %v, want blocked", view, err)
	}
	if _, err := h.svc.Approve(ctx, id, user, shared.MustIDFromString(h.tenant), mcpoauth.Actor{}); !errors.Is(err, mcpoauth.ErrPolicy) {
		t.Fatalf("approve while off: %v", err)
	}
}

func TestPolicyVerifiedClientsOnly(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	user := h.member(h.tenant, "owner")
	// Not on the platform list here: the harness lists assistant.example,
	// so build a service without it.
	strict := h.withTrustedHosts(nil)
	id, aerr := strict.StartAuthorization(ctx, authorizeQuery(nil))
	if aerr != nil {
		t.Fatal(aerr)
	}
	view, err := strict.ConsentRequest(ctx, id, user, shared.MustIDFromString(h.tenant))
	if err != nil || view.Verified || view.Blocked != mcpoauth.BlockedClientNotFound {
		t.Fatalf("unverified client view %+v %v", view, err)
	}
	if _, err := strict.Approve(ctx, id, user, shared.MustIDFromString(h.tenant), mcpoauth.Actor{}); !errors.Is(err, mcpoauth.ErrPolicy) {
		t.Fatalf("unverified client approved: %v", err)
	}
	// The organization lists the host: verified and allowed.
	h.policies[h.tenant] = tenantdom.MCPSettings{ClientHosts: []string{"assistant.example"}}
	id, _ = strict.StartAuthorization(ctx, authorizeQuery(nil))
	view, err = strict.ConsentRequest(ctx, id, user, shared.MustIDFromString(h.tenant))
	if err != nil || !view.Verified || view.Blocked != "" {
		t.Fatalf("listed host view %+v %v", view, err)
	}
	// Any client: allowed but still unverified.
	h.policies[h.tenant] = tenantdom.MCPSettings{AnyClient: true}
	id, _ = strict.StartAuthorization(ctx, authorizeQuery(nil))
	view, err = strict.ConsentRequest(ctx, id, user, shared.MustIDFromString(h.tenant))
	if err != nil || view.Verified || view.Blocked != "" {
		t.Fatalf("any-client view %+v %v", view, err)
	}
	if _, err := strict.Approve(ctx, id, user, shared.MustIDFromString(h.tenant), mcpoauth.Actor{}); err != nil {
		t.Fatalf("any-client approve: %v", err)
	}
}

func TestPolicyScopesCapGrantsAndTokens(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	h.policies[h.tenant] = tenantdom.MCPSettings{Scopes: []string{"mcp:findings.read"}}
	tok, oerr := h.exchange(h.approve(user, h.tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if tok.Scope != "mcp:findings.read" {
		t.Fatalf("granted %q beyond the policy", tok.Scope)
	}
	// A later, narrower policy narrows existing tokens at once.
	h.policies[h.tenant] = tenantdom.MCPSettings{Scopes: []string{"mcp:assets.read"}}
	p, err := h.principal(tok.AccessToken)
	if err != nil || len(p.Permissions) != 0 {
		t.Fatalf("permissions under the narrower policy: %v %v", p, err)
	}
}

// An application that asks for everything the 401 names, "Read for you" with
// it, signs in under an organization that allows less, and gets less.
func TestPolicyWithoutTheBroadReadingStillSignsIn(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	asks := authorizeQuery(map[string]string{"scope": mcpdom.Join(mcpdom.ReadScopes())})
	tenant := shared.MustIDFromString(h.tenant)

	h.policies[h.tenant] = tenantdom.MCPSettings{Scopes: []string{"mcp:findings.read", "mcp:assets.read"}}
	id, aerr := h.svc.StartAuthorization(t.Context(), asks)
	if aerr != nil {
		t.Fatal(aerr)
	}
	view, err := h.svc.ConsentRequest(t.Context(), id, user, tenant)
	if err != nil {
		t.Fatal(err)
	}
	shown := false
	for _, sc := range view.Scopes {
		if sc.Scope == mcpdom.ScopeRead {
			shown = true
			if sc.Granted || !sc.NotAllowed {
				t.Errorf("the page shows the broad reading as given: %+v", sc)
			}
		}
	}
	if !shown {
		t.Error("the page does not show that the broad reading was asked for")
	}
	tok, texErr := h.exchange(h.approve(user, h.tenant, asks), verifier, nil)
	if texErr != nil {
		t.Fatalf("the sign-in fails: %v", texErr)
	}
	if tok.Scope != "mcp:assets.read mcp:findings.read" {
		t.Errorf("granted %q", tok.Scope)
	}
	p, err := h.principal(tok.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	for _, perm := range p.Permissions {
		if perm != "findings:read" && perm != "assets:read" {
			t.Errorf("the token carries %s", perm)
		}
	}
	if len(p.Permissions) != 2 {
		t.Errorf("permissions %v", p.Permissions)
	}
	if _, oerr := h.refresh(tok.RefreshToken, nil); oerr != nil {
		t.Errorf("the connection does not renew: %v", oerr)
	}
}

func TestPolicyRefreshLifetime(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	tok, oerr := h.exchange(h.approve(user, h.tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	h.policies[h.tenant] = tenantdom.MCPSettings{RefreshDays: 7}
	h.exec(`UPDATE mcp_oauth_grants SET created_at = now() - interval '8 days' WHERE tenant_id = $1`, h.tenant)
	if _, oerr := h.refresh(tok.RefreshToken, nil); oerr == nil {
		t.Fatal("refresh beyond the organization's connection lifetime")
	}
	if _, err := h.principal(tok.AccessToken); err == nil {
		t.Fatal("grant survived the lifetime check")
	}
}
