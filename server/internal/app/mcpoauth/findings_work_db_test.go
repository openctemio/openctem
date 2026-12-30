package mcpoauth_test

// Working on findings is a scope of its own: a connection made before it
// existed gets nothing by it, and its person is told to connect again.
//
// DB-gated: DATABASE_URL must point at a migrated *_test database.

import (
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func TestFindingsWork_AnOlderConnectionGetsNothing_DB(t *testing.T) {
	h := newHarness(t)
	held := []string{"findings:read", "findings:write", "findings:status", "findings:assign", "findings:delete"}
	user := h.member(h.tenant, "member", held...)
	connect := func(user shared.ID, tenant, scopes string) []string {
		t.Helper()
		tok, oerr := h.exchange(h.approve(user, tenant, authorizeQuery(map[string]string{"scope": scopes})), verifier, nil)
		if oerr != nil {
			t.Fatal(oerr)
		}
		p, err := h.principal(tok.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		return p.Permissions
	}
	want := func(when string, user shared.ID, tenant string, names ...string) {
		t.Helper()
		got, err := h.svc.ToReconnect(t.Context(), shared.MustIDFromString(tenant), user)
		if err != nil || !slices.Equal(got, names) {
			t.Errorf("%s: %v %v, want %v", when, got, err, names)
		}
	}

	want("nothing connected", user, h.tenant)
	if got := connect(user, h.tenant, "mcp:findings.read mcp:work"); slices.Contains(got, "findings:status") || slices.Contains(got, "findings:assign") {
		t.Errorf("the older connection may %v", got)
	}
	want("connected before", user, h.tenant, "Desk Assistant")
	want("another member", h.member(h.tenant, "member", held...), h.tenant)
	h.join(h.other, user.String(), "member")
	want("another organization", user, h.other)

	h.policies[h.tenant] = tenantdom.MCPSettings{Scopes: []string{"mcp:findings.read", "mcp:work"}}
	want("the organization does not allow it", user, h.tenant)
	delete(h.policies, h.tenant)
	h.held[user.String()] = []string{"findings:read"}
	want("the person may not work on findings", user, h.tenant)
	h.held[user.String()] = held

	got := connect(user, h.tenant, "mcp:findings.read mcp:findings.work")
	if !slices.Contains(got, "findings:status") || !slices.Contains(got, "findings:assign") || slices.Contains(got, "findings:delete") || slices.Contains(got, "findings:write") {
		t.Errorf("the new connection may %v", got)
	}
	want("connected again", user, h.tenant)
}
