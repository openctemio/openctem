package mcpoauth_test

import (
	"context"
	"net/url"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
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
