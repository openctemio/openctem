package mcpoauth_test

import (
	"context"
	"net/url"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// The connection has the level the person chose, and the page starts at
// reading for an application nobody vouches for.
func TestAccessLevel_IsWhatTheConnectionGets(t *testing.T) {
	for level, want := range map[mcpoauth.AccessLevel]string{
		"":                      "mcp:read mcp:write", // a page without the choice listed both
		mcpoauth.AccessAll:      "mcp:read mcp:write",
		mcpoauth.AccessFindings: "mcp:findings.work mcp:read mcp:work",
		mcpoauth.AccessPropose:  "mcp:read mcp:work",
		mcpoauth.AccessRead:     "mcp:read",
	} {
		t.Run("level "+string(level), func(t *testing.T) {
			h := newHarness(t)
			user := h.member(h.tenant, "member", "findings:read", "findings:comment", "findings:status")
			id, view := h.consent(user, h.tenant, "mcp:read mcp:write")
			start := mcpoauth.AccessRead
			if view.Verified {
				start = mcpoauth.AccessAll
			}
			if len(view.AccessLevels) != 4 || view.AccessLevel != start {
				t.Errorf("verified %v: starts at %q with %v", view.Verified, view.AccessLevel, view.AccessLevels)
			}
			to, err := h.svc.ApproveChoice(context.Background(), id, user, shared.MustIDFromString(h.tenant), mcpoauth.Choice{Level: level}, mcpoauth.Actor{})
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(to)
			tok, oerr := h.exchange(u.Query().Get("code"), verifier, nil)
			if oerr != nil {
				t.Fatal(oerr)
			}
			if tok.Scope != want {
				t.Errorf("the connection has %q, want %q", tok.Scope, want)
			}
			if want != "mcp:read mcp:write" {
				if _, oerr := h.refresh(tok.RefreshToken, map[string]string{"scope": "mcp:read mcp:write"}); oerr == nil {
					t.Error("a renewal got the wider access back")
				}
			}
		})
	}
}

// The page says that nothing can be allowed exactly when allowing is refused:
// by the person's role, or by the organization's policy.
func TestConsentPage_OffersWhatApprovalGives(t *testing.T) {
	for name, tc := range map[string]struct {
		held   []string
		policy tenantdom.MCPSettings
		scope  string
		want   bool
	}{
		"the role allows it":          {held: []string{"findings:read"}, scope: "mcp:findings.read", want: true},
		"the role has none of it":     {held: []string{"dashboard:read"}, scope: "mcp:findings.read"},
		"the policy has none of it":   {held: []string{"findings:read"}, policy: tenantdom.MCPSettings{Scopes: []string{"mcp:pentest.read"}}, scope: "mcp:findings.read"},
		"one of two is allowed":       {held: []string{"findings:read"}, scope: "mcp:findings.read mcp:pentest.read", want: true},
		"nobody gives administration": {held: []string{"settings:write"}, scope: "mcp:write"},
		// A request that names no scope is asked for the offered ones.
		"no scope, some of it theirs":      {held: []string{"findings:read"}, want: true},
		"no scope, only changes theirs":    {held: []string{"findings:comment"}, want: true},
		"no scope, nothing of it theirs":   {held: []string{"settings:write"}},
		"no scope, less by policy":         {held: []string{"findings:read"}, policy: tenantdom.MCPSettings{Scopes: []string{"mcp:findings.read"}}, want: true},
		"no scope, nothing by policy":      {held: []string{"findings:read"}, policy: tenantdom.MCPSettings{Scopes: []string{"mcp:pentest.read"}}},
		"no scope, only a refresh token":   {held: []string{"findings:read"}, scope: "offline_access", want: true},
		"no scope, only changes by policy": {held: []string{"findings:read"}, policy: tenantdom.MCPSettings{Scopes: []string{"mcp:write"}}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			tc.policy.AnyClient = true
			h.policies[h.tenant] = tc.policy
			user := h.member(h.tenant, "member", tc.held...)
			id, view := h.consent(user, h.tenant, tc.scope)
			offered := slices.ContainsFunc(view.Scopes, func(s mcpoauth.ScopeView) bool { return s.Granted })
			_, err := h.svc.Approve(context.Background(), id, user, shared.MustIDFromString(h.tenant), mcpoauth.Actor{})
			if offered != tc.want || (err == nil) != tc.want {
				t.Errorf("the page offers something: %v, allowing it: %v, want %v for both", offered, err, tc.want)
			}
		})
	}
}
