package mcpoauth_test

// A scope the organization's policy no longer allows does not let a
// connection work without asking: the policy applies to the next request.
// What a connection may still do (comment, send a request, save a draft) is
// exactly what its remaining scopes allow.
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

func TestARemovedScopeDoesNotLetAConnectionWorkWithoutAsking(t *testing.T) {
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
			check("removed", false)
			e.policies[e.tenant] = tenantdom.MCPSettings{}
			check("put back", true)

			// The person's own answer wins over the scopes.
			e.policies[e.tenant] = policyWithout(c.removed)
			decide(false)
			if ev := e.audit.find(auditdom.ActionMCPAskFirstChanged); ev == nil || ev.Metadata["asked_before"] != true {
				t.Errorf("audit does not say it asked before: %+v", ev)
			}
			check("removed, the person says do not ask", true)
			decide(true)
			check("removed, the person says ask", false)
			e.policies[e.tenant] = tenantdom.MCPSettings{}
			check("put back, the person says ask", false)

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
// connection may act, and only after asking, unless it holds a scope for working
// without asking that the list names itself.
func TestARemovedScopeUnderAWiderOneActsOnlyAfterAsking(t *testing.T) {
	list := policyWithout(append(containing(mcpoauthdom.ScopeFindingsComment), mcpoauthdom.ScopeFindingsWork)...)
	list.Scopes = append(list.Scopes, string(mcpoauthdom.ScopeWrite))
	for asked, c := range map[string]struct {
		may    string
		atOnce bool
	}{
		"mcp:findings.comment": {"findings:comment", false},
		"mcp:work":             {"findings:comment", false},
		"mcp:findings.work":    {"findings:status", false},
		"mcp:work mcp:write":   {"findings:comment", true},
	} {
		atOnce := c.atOnce
		t.Run(asked, func(t *testing.T) {
			e := newFullDataEnv(t)
			owner := e.member(e.tenant, "owner")
			tok, oerr := e.exchange(e.approve(owner, e.tenant, authorizeQuery(map[string]string{"scope": asked})), verifier, nil)
			if oerr != nil {
				t.Fatal(oerr)
			}
			e.policies[e.tenant] = list
			p, err := e.principal(tok.AccessToken)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(p.Permissions, c.may) {
				t.Errorf("the wider listed scope does not give the connection %s", c.may)
			}
			if p.RunsAtOnce != atOnce {
				t.Errorf("runs at once %v, want %v", p.RunsAtOnce, atOnce)
			}
			conns, err := e.svc.ListConnections(t.Context(), shared.MustIDFromString(e.tenant), &owner)
			if err != nil || len(conns) != 1 || conns[0].AsksFirst == atOnce {
				t.Errorf("the page says %+v %v", conns, err)
			}
		})
	}
}
