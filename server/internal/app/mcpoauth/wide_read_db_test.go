package mcpoauth_test

// "Read for you" at consent: a choice beside narrower reading, answered once
// per request, and remembered for the next sign-in of the same application.
//
// DB-gated: DATABASE_URL must point at a migrated *_test database.

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

const (
	wideAndNarrow = "mcp:findings.read mcp:read"
	narrowOnly    = "mcp:findings.read"
)

// consent opens a request for scopes and returns its id and the page's view.
func (h *harness) consent(user shared.ID, tenant, scopes string) (shared.ID, *mcpoauth.ConsentView) {
	h.t.Helper()
	id, aerr := h.svc.StartAuthorization(context.Background(), authorizeQuery(map[string]string{"scope": scopes}))
	if aerr != nil {
		h.t.Fatal(aerr)
	}
	view, err := h.svc.ConsentRequest(context.Background(), id, user, shared.MustIDFromString(tenant))
	if err != nil {
		h.t.Fatal(err)
	}
	return id, view
}

// allow answers the request and returns the token answer.
func (h *harness) allow(id, user shared.ID, tenant string, wide *bool) (*mcpoauth.TokenResponse, error) {
	h.t.Helper()
	to, err := h.svc.ApproveChoice(context.Background(), id, user, shared.MustIDFromString(tenant), mcpoauth.Choice{WideRead: wide}, mcpoauth.Actor{})
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(to)
	tok, oerr := h.exchange(u.Query().Get("code"), verifier, nil)
	if oerr != nil {
		h.t.Fatal(oerr)
	}
	return tok, nil
}

func (h *harness) wantStart(user shared.ID, tenant string, offered, ticked bool) {
	h.t.Helper()
	_, view := h.consent(user, tenant, wideAndNarrow)
	if view.WideReadAvailable != offered || view.WideRead != ticked {
		h.t.Errorf("the choice is offered %v and starts %v, want %v %v", view.WideReadAvailable, view.WideRead, offered, ticked)
	}
}

func TestWideRead_IsGrantedOnlyWhenChosen(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		name, asked string
		answer      *bool
		offered     bool
		want        string
		perms       []string
	}{
		{"chosen", wideAndNarrow, &yes, true, wideAndNarrow, []string{"assets:read", "findings:read"}},
		{"taken away", wideAndNarrow, &no, true, narrowOnly, []string{"findings:read"}},
		{"an older page names no answer", wideAndNarrow, nil, true, narrowOnly, []string{"findings:read"}},
		{"nothing narrower was asked", "mcp:read", nil, false, "mcp:read", []string{"assets:read", "findings:read"}},
		{"a write scope is not narrower reading", "mcp:read mcp:write", nil, false, "mcp:read mcp:write", nil},
		{"not asked, so an answer adds nothing", narrowOnly, &yes, false, narrowOnly, []string{"findings:read"}},
		{"the change scope stays without it", wideAndNarrow + " mcp:write", &no, true, narrowOnly + " mcp:write", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			user := h.member(h.tenant, "member", "findings:read", "assets:read", "findings:comment")
			id, view := h.consent(user, h.tenant, c.asked)
			if view.WideReadAvailable != c.offered || view.WideRead != c.offered {
				t.Errorf("the page offers %v, starts %v", view.WideReadAvailable, view.WideRead)
			}
			tok, err := h.allow(id, user, h.tenant, c.answer)
			if err != nil {
				t.Fatal(err)
			}
			if tok.Scope != c.want {
				t.Errorf("the token answer names %q, want %q", tok.Scope, c.want)
			}
			p, err := h.principal(tok.AccessToken)
			if err != nil {
				t.Fatal(err)
			}
			has := map[string]bool{}
			for _, perm := range p.Permissions {
				has[perm] = true
			}
			for _, perm := range c.perms {
				if !has[perm] {
					t.Errorf("the token lacks %s: %v", perm, p.Permissions)
				}
			}
			if c.want == narrowOnly && len(p.Permissions) != 1 {
				t.Errorf("the token carries more than was chosen: %v", p.Permissions)
			}
			if c.want == narrowOnly+" mcp:write" && has["assets:read"] {
				t.Errorf("the change scope brings the reading back: %v", p.Permissions)
			}
			// A change the person presses in the console has the same rights:
			// what they took away does not come back there.
			pressed, err := h.withConfirmations().PrincipalOfConnection(t.Context(), shared.MustIDFromString(h.tenant), user, shared.MustIDFromString(p.GrantID))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(pressed.Permissions, p.Permissions) {
				t.Errorf("a press may use %v, the token %v", pressed.Permissions, p.Permissions)
			}
			// A renewal cannot ask for what was taken away.
			if c.want != c.asked {
				if _, oerr := h.refresh(tok.RefreshToken, map[string]string{"scope": c.asked}); oerr == nil {
					t.Error("a renewal got the scope back")
				}
			}
		})
	}
}

// One request, one answer: a second call cannot widen the first.
func TestWideRead_AnswerCannotBeChanged(t *testing.T) {
	yes, no := true, false
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	tenant := shared.MustIDFromString(h.tenant)
	id, _ := h.consent(user, h.tenant, wideAndNarrow)
	to, err := h.svc.ApproveChoice(t.Context(), id, user, tenant, mcpoauth.Choice{WideRead: &no}, mcpoauth.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ApproveChoice(t.Context(), id, user, tenant, mcpoauth.Choice{WideRead: &yes}, mcpoauth.Actor{}); !errors.Is(err, mcpoauth.ErrConsentUnavailable) {
		t.Fatalf("a second answer: %v", err)
	}
	u, _ := url.Parse(to)
	tok, oerr := h.exchange(u.Query().Get("code"), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if tok.Scope != narrowOnly {
		t.Errorf("granted %q after the second call", tok.Scope)
	}
}

// The next sign-in starts from this person's last answer for this
// application in this organization, an ended connection counts too.
func TestWideRead_StartsFromTheLastAnswer(t *testing.T) {
	yes, no := true, false
	h := newHarness(t)
	user, colleague := h.member(h.tenant, "owner"), h.member(h.tenant, "owner")
	h.join(h.other, user.String(), "owner")
	answer := func(wide *bool) string {
		t.Helper()
		id, _ := h.consent(user, h.tenant, wideAndNarrow)
		tok, err := h.allow(id, user, h.tenant, wide)
		if err != nil {
			t.Fatal(err)
		}
		return tok.AccessToken
	}
	h.wantStart(user, h.tenant, true, true)
	token := answer(&no)
	h.wantStart(user, h.tenant, true, false)
	h.wantStart(colleague, h.tenant, true, true)
	h.wantStart(user, h.other, true, true)

	p, err := h.principal(token)
	if err != nil {
		t.Fatal(err)
	}
	h.exec(`UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1`, p.GrantID)
	h.wantStart(user, h.tenant, true, false)

	// No answer is not an answer: an older page does not change the start.
	answer(nil)
	h.wantStart(user, h.tenant, true, false)
	answer(&yes)
	h.wantStart(user, h.tenant, true, true)
}

// Where the organization or the person's role gives no wide reading there is
// nothing to choose, and the sign-in goes on with the rest.
func TestWideRead_NotOfferedWhereItWouldGiveNothing(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	h.policies[h.tenant] = tenantdom.MCPSettings{Scopes: []string{narrowOnly}}
	h.wantStart(user, h.tenant, false, false)

	// Allowed again between opening the page and Allow: still not given.
	id, _ := h.consent(user, h.tenant, wideAndNarrow)
	h.policies[h.tenant] = tenantdom.MCPSettings{}
	tok, err := h.allow(id, user, h.tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Scope != narrowOnly {
		t.Errorf("granted %q, which the page did not show as given", tok.Scope)
	}
}

// A terminal's sign-in has the same choice.
func TestWideRead_TerminalSignIn(t *testing.T) {
	no := false
	h := newHarness(t)
	tenant := shared.MustIDFromString(h.tenant)
	user := h.member(h.tenant, "owner")
	resp, oerr := h.svc.StartDeviceAuthorization(t.Context(), url.Values{
		"client_id": {mcpdom.DeviceClientID}, "scope": {wideAndNarrow}, "resource": {resource},
	}, mcpoauth.Actor{IP: "203.0.113.7"})
	if oerr != nil {
		t.Fatal(oerr)
	}
	id, err := h.svc.EnterUserCode(t.Context(), resp.UserCode, user, tenant)
	if err != nil {
		t.Fatal(err)
	}
	view, err := h.svc.ConsentRequest(t.Context(), id, user, tenant)
	if err != nil || !view.WideReadAvailable || !view.WideRead {
		t.Fatalf("the page offers no choice: %+v %v", view, err)
	}
	if _, err := h.svc.ApproveChoice(t.Context(), id, user, tenant, mcpoauth.Choice{WideRead: &no}, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	tok, oerr := h.pollAfterInterval(resp.DeviceCode, mcpdom.DeviceClientID)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if tok.Scope != narrowOnly {
		t.Errorf("the terminal got %q", tok.Scope)
	}
}
