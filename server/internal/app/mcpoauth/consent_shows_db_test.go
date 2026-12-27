package mcpoauth_test

import (
	"context"
	"net/url"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// An authorization error goes back to an application the platform vouches
// for. For any other the browser stays on the error page: no person has seen
// the request yet.
func TestAuthorizeErrorRedirectsToVerifiedClientsOnly(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	bad := map[string]string{"client_id": otherCIMD, "redirect_uri": otherRedir, "response_type": "none"}
	_, aerr := h.withTrustedHosts(nil).StartAuthorization(ctx, authorizeQuery(bad))
	if aerr == nil || aerr.Redirect || aerr.Code != "unsupported_response_type" {
		t.Errorf("not vouched for: %+v, want the error without a redirect", aerr)
	}
	u, err := url.Parse(otherCIMD)
	if err != nil {
		t.Fatal(err)
	}
	_, aerr = h.withTrustedHosts([]string{u.Hostname()}).StartAuthorization(ctx, authorizeQuery(bad))
	if aerr == nil || !aerr.Redirect {
		t.Errorf("vouched for by the platform: %+v, want a redirect", aerr)
	}
}

// The loopback warning is about the address this request uses, whatever other
// addresses the application lists.
func TestLoopbackWarningFollowsTheRequest(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.cfg.Fetcher.(fakeFetcher)[clientID].RedirectURIs = []string{redirect, "https://assistant.example/cb"}
	user := h.member(h.tenant, "owner")
	for uri, want := range map[string]bool{redirect: true, "https://assistant.example/cb": false} {
		id, aerr := h.svc.StartAuthorization(ctx, authorizeQuery(map[string]string{"redirect_uri": uri}))
		if aerr != nil {
			t.Fatal(aerr)
		}
		v, err := h.svc.ConsentRequest(ctx, id, user, shared.MustIDFromString(h.tenant))
		if err != nil {
			t.Fatal(err)
		}
		if v.LoopbackOnly != want {
			t.Errorf("%s: warning %v, want %v", uri, v.LoopbackOnly, want)
		}
	}
}

// A shorter connection life applies to the next request, not only to the next
// refresh.
func TestShorterLifeAppliesToAccessTokens(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	tok := h.connect(user, h.tenant)
	h.exec(`UPDATE mcp_oauth_grants SET created_at = now() - interval '3 days' WHERE user_id = $1`, user.String())
	if _, err := h.principal(tok.AccessToken); err != nil {
		t.Fatalf("within the default life: %v", err)
	}
	h.policies[h.tenant] = tenantdom.MCPSettings{RefreshDays: 1}
	if _, err := h.principal(tok.AccessToken); err == nil {
		t.Error("an access token works past the organization's connection life")
	}
}

// Once a person has seen the request and refused it, the answer goes back to
// the application, vouched for or not.
func TestRefusedConsentGoesBackToAnyClient(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svc := h.withTrustedHosts(nil)
	id, aerr := svc.StartAuthorization(ctx, authorizeQuery(map[string]string{"client_id": otherCIMD, "redirect_uri": otherRedir}))
	if aerr != nil {
		t.Fatal(aerr)
	}
	to, err := svc.Deny(ctx, id, h.member(h.tenant, "owner"), shared.MustIDFromString(h.tenant), mcpoauth.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(to)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host+u.Path != otherRedir || u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "st-1" {
		t.Errorf("refused consent goes to %s, want access_denied at %s", to, otherRedir)
	}
}
