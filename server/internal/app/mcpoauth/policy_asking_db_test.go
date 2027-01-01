package mcpoauth_test

// The scopes an organization's policy allows decide what a connection may do,
// not whether it asks: only its person switches asking on. A scope the policy
// no longer allows applies to the next request: what the connection may still
// do (comment, send a request, save a draft) is exactly what its remaining
// scopes allow.
//
// DB-gated: DATABASE_URL must point at a migrated *_test database.

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func policyWithout(removed ...mcpoauthdom.Scope) tenantdom.MCPSettings {
	var p tenantdom.MCPSettings
	for _, sc := range mcpoauthdom.AllScopes() {
		if !slices.Contains(removed, sc) {
			p.Scopes = append(p.Scopes, string(sc))
		}
	}
	return p
}

// containing lists the scopes that allow sc: itself and the wider ones.
func containing(sc mcpoauthdom.Scope) []mcpoauthdom.Scope {
	return slices.DeleteFunc(mcpoauthdom.AllScopes(), func(x mcpoauthdom.Scope) bool { return !mcpoauthdom.Contains(x, sc) })
}

func TestARemovedScopeKeepsWhatThePersonDecidedAboutAsking(t *testing.T) {
	for name, c := range map[string]struct {
		asked   string
		removed mcpoauthdom.Scope
		keeps   string
		own     mcpoauthdom.Scope
	}{
		"comment": {"mcp:findings.comment mcp:work", mcpoauthdom.ScopeWork, "findings:comment", mcpoauthdom.ScopeFindingsComment},
		"propose": {"mcp:findings.propose mcp:work", mcpoauthdom.ScopeWork, "findings:request", mcpoauthdom.ScopeFindingsPropose},
		"draft":   {"mcp:pentest.draft mcp:work", mcpoauthdom.ScopeWork, "pentest:findings:write", mcpoauthdom.ScopePentestDraft},
		"write":   {"mcp:findings.comment mcp:write", mcpoauthdom.ScopeWrite, "findings:comment", mcpoauthdom.ScopeFindingsComment},
	} {
		t.Run(name, func(t *testing.T) {
			e := newFullDataEnv(t)
			ctx := context.Background()
			tenant := shared.MustIDFromString(e.tenant)
			owner := e.member(e.tenant, "owner")
			tok, oerr := e.exchange(e.approve(owner, e.tenant, authorizeQuery(map[string]string{"scope": c.asked})), verifier, nil)
			if oerr != nil {
				t.Fatal(oerr)
			}
			var grant shared.ID
			// check reads what the next request and the connections page say.
			check := func(when string, atOnce bool) {
				t.Helper()
				p, err := e.principal(tok.AccessToken)
				if err != nil {
					t.Fatal(err)
				}
				grant = shared.MustIDFromString(p.GrantID)
				if p.RunsAtOnce != atOnce {
					t.Errorf("%s: runs at once %v, want %v", when, p.RunsAtOnce, atOnce)
				}
				if !slices.Contains(p.Permissions, c.keeps) {
					t.Errorf("%s: lost %s", when, c.keeps)
				}
				list, err := e.svc.ListConnections(ctx, tenant, &owner)
				if err != nil || len(list) != 1 {
					t.Fatalf("%s: connections %v %v", when, list, err)
				}
				if list[0].AsksFirst == atOnce {
					t.Errorf("%s: the page says asks first %v", when, list[0].AsksFirst)
				}
			}
			decide := func(ask bool) {
				t.Helper()
				if err := e.svc.SetAskFirst(ctx, tenant, grant, owner, ask, mcpoauth.Actor{}); err != nil {
					t.Fatal(err)
				}
			}

			check("before", true)
			e.policies[e.tenant] = policyWithout(c.removed)
			check("removed", true)
			e.policies[e.tenant] = tenantdom.MCPSettings{}
			check("put back", true)

			decide(true)
			check("the person says ask", false)
			e.policies[e.tenant] = policyWithout(c.removed)
			check("removed, the person says ask", false)
			decide(false)
			// The last such entry is the one of the line above.
			last := -1
			for i := range e.audit.events {
				if e.audit.events[i].Action == auditdom.ActionMCPAskFirstChanged {
					last = i
				}
			}
			if last < 0 || e.audit.events[last].Metadata["asked_before"] != true || e.audit.events[last].Metadata["ask_first"] != false {
				t.Errorf("audit does not say it asked before and no longer does")
			}
			check("removed, the person says do not ask", true)

			// With its own scope and every wider one removed too, the act is not
			// possible at all.
			e.policies[e.tenant] = policyWithout(containing(c.own)...)
			p, err := e.principal(tok.AccessToken)
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(p.Permissions, c.keeps) {
				t.Errorf("own scope removed too: still holds %s", c.keeps)
			}
		})
	}
}

// A scope taken off the list whose acts a wider listed scope still covers: the
// connection goes on acting, and it asks when its person switched that on.
func TestARemovedScopeUnderAWiderOneStillActs(t *testing.T) {
	list := policyWithout(append(containing(mcpoauthdom.ScopeFindingsComment), mcpoauthdom.ScopeFindingsWork)...)
	list.Scopes = append(list.Scopes, string(mcpoauthdom.ScopeWrite))
	for asked, may := range map[string]string{
		"mcp:findings.comment": "findings:comment",
		"mcp:work":             "findings:comment",
		"mcp:findings.work":    "findings:status",
	} {
		t.Run(asked, func(t *testing.T) {
			e := newFullDataEnv(t)
			tenant, owner := shared.MustIDFromString(e.tenant), e.member(e.tenant, "owner")
			tok, oerr := e.exchange(e.approve(owner, e.tenant, authorizeQuery(map[string]string{"scope": asked})), verifier, nil)
			if oerr != nil {
				t.Fatal(oerr)
			}
			e.policies[e.tenant] = list
			for _, ask := range []bool{false, true} {
				p, err := e.principal(tok.AccessToken)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Contains(p.Permissions, may) {
					t.Errorf("the wider listed scope does not give the connection %s", may)
				}
				conns, err := e.svc.ListConnections(t.Context(), tenant, &owner)
				if err != nil || len(conns) != 1 || conns[0].AsksFirst != ask || p.RunsAtOnce == ask {
					t.Errorf("switched on %v: runs at once %v; the page says %+v %v", ask, p.RunsAtOnce, conns, err)
				}
				if err := e.svc.SetAskFirst(t.Context(), tenant, shared.MustIDFromString(p.GrantID), owner, true, mcpoauth.Actor{}); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
