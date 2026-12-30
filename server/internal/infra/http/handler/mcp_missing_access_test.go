package handler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// connectionWith is a call of an application whose connection carries has and
// whose person holds the rights of p.
func connectionWith(t *testing.T, p *mcpoauthapp.Principal, offered []string, has ...string) context.Context {
	t.Helper()
	ctx := context.WithValue(t.Context(), middleware.PermissionsKey, has)
	ctx = context.WithValue(ctx, middleware.UserIDKey, wtUser)
	provider := middleware.AuthProviderAPIKey
	if p != nil {
		provider = middleware.AuthProviderMCPOAuth
		p.TenantID, p.UserID = wtTenant, wtUser
		ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, p)
	}
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, provider)
	return context.WithValue(ctx, mcpPolicyKey{}, tenant.MCPSettings{Scopes: offered})
}

const (
	saysTheyMay   = "The user has this right"
	saysNotKnown  = "Whether the user has it is not known here"
	saysReconnect = "connects this application again"
)

// A move the connection cannot make is not told as a right the person lacks.
func TestFindingMoves_SaysWhoLacksTheRight(t *testing.T) {
	read, all := []string{"findings:read"}, []string{"findings:read", "findings:status"}
	for name, c := range map[string]struct {
		p          *mcpoauthapp.Principal
		offered    []string
		code, says string
		reconnect  bool
	}{
		"the person has it":   {&mcpoauthapp.Principal{Held: all}, nil, blockConnectionLacksRight, saysTheyMay, true},
		"an owner has it":     {&mcpoauthapp.Principal{HeldAll: true}, nil, blockConnectionLacksRight, saysTheyMay, true},
		"no scope is offered": {&mcpoauthapp.Principal{Held: all}, []string{"mcp:findings.read"}, blockOrganizationLimitsAI, saysTheyMay, false},
		"the person lacks it": {&mcpoauthapp.Principal{Held: read}, nil, vulnerability.BlockMissingPermission, "", false},
		"rights not read":     {&mcpoauthapp.Principal{}, nil, vulnerability.BlockMissingPermission, saysNotKnown, false},
		"an API key":          {nil, nil, vulnerability.BlockMissingPermission, saysNotKnown, false},
	} {
		h := newTestMCP(&fakeFindingReader{})
		moves, _, err := h.findingMoves(connectionWith(t, c.p, c.offered, "findings:read"), wtTenant, wtFinding)
		if err != nil || len(moves) != 1 || len(moves[0].Blocked) != 1 || moves[0].Allowed {
			t.Fatalf("%s: %+v %v", name, moves, err)
		}
		b := moves[0].Blocked[0]
		if b.Code != c.code || b.Params["permission"] != "findings:status" {
			t.Errorf("%s: %+v, want %s", name, b, c.code)
		}
		if msg := b.Params["message"]; !strings.Contains(msg, c.says) || (c.says == "") != (msg == "") || strings.Contains(msg, saysReconnect) != c.reconnect {
			t.Errorf("%s: %q", name, msg)
		}
	}
}

// Whose gap it is, for one right and for several.
func TestWhatIsMissing(t *testing.T) {
	p := func() *mcpoauthapp.Principal {
		return &mcpoauthapp.Principal{Held: []string{"assets:read", "findings:read", "findings:status", "findings:approve"}}
	}
	for name, c := range map[string]struct {
		p       *mcpoauthapp.Principal
		offered []string
		perm    string
		want    missingAccess
	}{
		"nothing":                             {p(), nil, "assets:read", missingNothing},
		"the connection":                      {p(), nil, "findings:status", missingOnConnection},
		"the organization":                    {p(), []string{"mcp:findings.read"}, "findings:status", missingByPolicy},
		"the person, whatever the policy":     {p(), []string{"mcp:findings.read"}, "findings:delete", missingRight},
		"approving, which no application may": {p(), nil, "findings:approve", missingPageOnly},
		"rights not read":                     {&mcpoauthapp.Principal{}, nil, "findings:status", missingUnknown},
		"an API key":                          {nil, nil, "findings:status", missingUnknown},
	} {
		if got := whatIsMissing(connectionWith(t, c.p, c.offered, "assets:read"), c.perm); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// The person's own session in the product: what is missing, they lack.
	session := context.WithValue(t.Context(), middleware.AuthProviderKey, middleware.AuthProviderLocal)
	if got := whatIsMissing(session, "findings:status"); got != missingRight {
		t.Errorf("a session: %q", got)
	}
	// Either of two is enough: the one easier to get counts. All of several:
	// the hardest.
	ctx := connectionWith(t, p(), nil, "assets:read")
	if got := whatIsMissingOfAny(ctx, "findings:delete", "findings:status"); got != missingOnConnection {
		t.Errorf("one of two: %q", got)
	}
	if got := whatIsMissingOfAll(ctx, "findings:delete", "findings:status"); got != missingRight {
		t.Errorf("both: %q", got)
	}
}

// What the organization keeps from AI is no right the person lacks, and no
// new connection changes it.
func TestFindingMoves_KeptFromAI(t *testing.T) {
	ctx := connectionWith(t, &mcpoauthapp.Principal{HeldAll: true}, nil, "findings:read")
	ctx = middleware.WithAIAgentLimit(ctx, func(p string) bool { return p == "findings:status" })
	moves, _, err := newTestMCP(&fakeFindingReader{}).findingMoves(ctx, wtTenant, wtFinding)
	if err != nil {
		t.Fatal(err)
	}
	if b := moves[0].Blocked[0]; b.Code != blockOrganizationLimitsAI || !strings.Contains(b.Params["message"], saysTheyMay) || strings.Contains(b.Params["message"], saysReconnect) {
		t.Errorf("%+v", b)
	}
}

// The answer links the page where the person can do it.
func TestListFindingTransitions_LinksTheFinding(t *testing.T) {
	h := newFullMCP()
	h.findings = &fakeFindingReader{finding: makeScannerFinding(t)}
	raw, err := h.toolListFindingTransitions(connectionWith(t, &mcpoauthapp.Principal{HeldAll: true}, nil, "findings:read"), wtTenant,
		json.RawMessage(`{"finding_id":"`+wtFinding+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(raw)
	if !strings.Contains(string(text), `"console_url":"https://openctem.example/`) || !strings.Contains(string(text), "/findings/"+wtFinding) {
		t.Errorf("no link: %s", text)
	}
}

// A refused tool, a part left out and a filter say whose gap it is.
func TestRefusals_SayWhoLacksTheRight(t *testing.T) {
	h := newFullMCP()
	tool := h.toolNamed("list_findings")
	held := func(p ...string) *mcpoauthapp.Principal {
		return &mcpoauthapp.Principal{Held: append([]string{"assets:read"}, p...)}
	}
	for name, c := range map[string]struct {
		p    *mcpoauthapp.Principal
		says string
	}{
		"the connection": {held("findings:read"), saysTheyMay},
		"the person":     {held(), "The user does not have this right"},
		"an API key":     {nil, saysNotKnown},
	} {
		ctx := connectionWith(t, c.p, nil, "assets:read")
		if e := h.toolGate(ctx, wtTenant, tool); e == nil || e.Code != mcpErrPermissionDenied || !strings.Contains(e.Message, c.says) {
			t.Errorf("%s, a tool: %+v", name, e)
		}
		if e := noAccessSection(ctx, "findings", "findings:read"); !strings.Contains(e.Message, c.says) || !strings.Contains(e.Message, "It does not mean there are none.") {
			t.Errorf("%s, a part: %+v", name, e)
		}
		if _, err := h.toolSearchAssets(ctx, wtTenant, json.RawMessage(`{"cve":"CVE-2026-0001"}`)); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s, a filter: %v", name, err)
		}
	}
	// One right the person lacks is enough: a new connection would not help.
	ctx := connectionWith(t, held("findings:read"), nil, "assets:read")
	if msg := sayMissing(ctx, false, "findings:read", "findings:delete"); !strings.Contains(msg, "does not have this right (findings:delete)") || strings.Contains(msg, saysReconnect) {
		t.Errorf("two rights, one missing: %s", msg)
	}
}

// my_work names what is left out because of the connection, requests that
// wait for the person's decision too.
func TestMyWork_LeftOutBecauseOfTheConnection(t *testing.T) {
	for name, c := range map[string]struct {
		p    *mcpoauthapp.Principal
		want string
	}{
		"the person may":     {&mcpoauthapp.Principal{HeldAll: true}, "findings, requests"},
		"the person may not": {&mcpoauthapp.Principal{Held: []string{"pentest:campaigns:read"}}, ""},
		"an API key":         {nil, ""},
	} {
		out := &myWorkAnswer{meta: map[string]any{}, data: map[string]any{}}
		ctx := connectionWith(t, c.p, nil)
		out.leaveOut(ctx, "findings:read", "findings", "requests")
		out.note()
		if got, _ := out.meta["not_included_note"].(string); strings.Contains(got, saysTheyMay) != (c.want != "") || !strings.Contains(got, c.want) || !strings.Contains(got, "It does not mean there is nothing.") {
			t.Errorf("%s: %s", name, got)
		}
	}
}
