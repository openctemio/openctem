package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// reader is a connection to read only, of a person who may do more.
func reader() *mcpoauthapp.Principal {
	return &mcpoauthapp.Principal{GrantID: wtGrant, ClientID: "https://assistant.example/c.json", HeldAll: true,
		Scopes: []mcpoauth.Scope{mcpoauth.ScopeFindingsRead}, Permissions: []string{"findings:read"}}
}

type asking struct {
	t      *testing.T
	h      *MCPHandler
	policy tenant.MCPSettings
}

func newAsking(t *testing.T) *asking {
	a := &asking{t: t, h: newFullMCP()}
	a.h.SetResourceMetadataURL("https://openctem.example/.well-known/oauth-protected-resource/api/v1/mcp")
	return a
}

type policyFunc func() tenant.MCPSettings

func (f policyFunc) MCPPolicy(context.Context, shared.ID) (tenant.MCPSettings, error) {
	return f(), nil
}

func (a *asking) send(p *mcpoauthapp.Principal, body string) *httptest.ResponseRecorder {
	a.t.Helper()
	a.h.SetAIPolicy(policyFunc(func() tenant.MCPSettings { return a.policy }))
	perms := []string{"findings:read"}
	if p != nil {
		perms = p.Permissions
	}
	ctx := context.WithValue(connectionWith(a.t, p, nil, perms...), middleware.TenantIDKey, wtTenant)
	rec := httptest.NewRecorder()
	a.h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", strings.NewReader(body)))
	return rec
}

func (a *asking) list(p *mcpoauthapp.Principal) map[string]string {
	a.t.Helper()
	var out struct {
		Result struct {
			Tools []struct{ Name, Description string } `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(a.send(p, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`).Body.Bytes(), &out); err != nil {
		a.t.Fatal(err)
	}
	m := map[string]string{}
	for _, t := range out.Result.Tools {
		m[t.Name] = t.Description
	}
	return m
}

var scopeParam = regexp.MustCompile(`scope="([^"]*)"`)

const commentArgs = `{"finding_id":"` + wtFinding + `","content":"triage note"}`

// call returns the scopes the answer asks for ("" for no challenge) and its text.
func (a *asking) call(p *mcpoauthapp.Principal, tool, args string) (string, string) {
	a.t.Helper()
	rec := a.send(p, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`)
	ch := rec.Header().Get("WWW-Authenticate")
	if (rec.Code == http.StatusForbidden) != (ch != "") {
		a.t.Fatalf("status %d with challenge %q", rec.Code, ch)
	}
	if ch == "" {
		return "", rec.Body.String()
	}
	return scopeParam.FindStringSubmatch(ch)[1], rec.Body.String()
}

const notYet = "Not allowed for this connection yet"

// A connection to read only is shown the tools its person could allow it, and
// only those.
func TestMCPList_ShowsWhatThePersonCouldAllow(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*mcpoauthapp.Principal)
		policy tenant.MCPSettings
		key    bool
		want   bool
	}{
		"only the connection lacks it":       {want: true},
		"the wide one is on the list":        {policy: tenant.MCPSettings{Scopes: []string{"mcp:read", "mcp:write"}}, want: true},
		"the organization does not offer it": {policy: tenant.MCPSettings{Scopes: []string{"mcp:read"}}},
		"the organization lets AI only read": {policy: tenant.MCPSettings{ActsMode: "read_only"}},
		"the person lacks it":                {change: func(p *mcpoauthapp.Principal) { p.HeldAll, p.Held = false, []string{"findings:read"} }},
		"the person's rights are not known":  {change: func(p *mcpoauthapp.Principal) { p.HeldAll = false }},
		"signed in with a code":              {change: func(p *mcpoauthapp.Principal) { p.Flow = mcpoauth.FlowDevice }},
		"an API key":                         {key: true},
	} {
		a := newAsking(t)
		a.policy = c.policy
		p := reader()
		if c.change != nil {
			c.change(p)
		}
		if c.key {
			p = nil
		}
		if _, ok := a.list(p)["add_finding_comment"]; ok != c.want {
			t.Errorf("%s: listed %v, want %v", name, ok, c.want)
		}
	}
	// A tool that only reads is not shown, and what the connection has reads as
	// before.
	a := newAsking(t)
	got := a.list(reader())
	if _, ok := got["search_assets"]; ok || got["list_findings"] == "" {
		t.Errorf("reading: %v %q", ok, got["list_findings"])
	}
	// Its list is never longer than that of a connection with every scope, whose
	// size TestToolList_IsTheNormalDay limits.
	for name, text := range got {
		if text != a.h.toolNamed(name).Description {
			t.Errorf("%s is listed with another text: %s", name, text)
		}
	}
}

// find_tools brings them too, for a tool that is not in the list.
func TestMCPFindTools_BringsWhatThePersonCouldAllow(t *testing.T) {
	a := newAsking(t)
	if a.list(reader())[toolChangeWith] == "" {
		t.Error("the runner of tools that change something is not listed")
	}
	_, text := a.call(reader(), toolFind, `{"job":"report a false positive"}`)
	if !strings.Contains(text, "propose_finding_status") || !strings.Contains(text, notYet) {
		t.Errorf("found: %s", text)
	}
	if ask, text := a.call(reader(), toolChangeWith, `{"tool":"propose_finding_status","arguments":`+proposeFPArgs+`}`); !strings.Contains(ask, "mcp:findings.propose") {
		t.Errorf("through the runner: %q %s", ask, text)
	}
}

// The call asks for the narrowest scope that carries the tool and changes
// nothing.
func TestMCPChallenge_NarrowestScope(t *testing.T) {
	for tool, c := range map[string]struct{ args, want string }{
		"add_finding_comment":    {commentArgs, "mcp:findings.comment mcp:findings.read"},
		"propose_finding_status": {proposeFPArgs, "mcp:findings.propose mcp:findings.read"},
		"withdraw_request":       {`{}`, "mcp:findings.propose mcp:findings.read"},
		"report_fix":             {`{}`, "mcp:findings.read mcp:work"},
		"draft_pentest_finding":  {`{}`, "mcp:findings.read mcp:pentest.draft"},
		"update_findings":        {`{}`, "mcp:findings.read mcp:findings.work"},
	} {
		a := newAsking(t)
		comments, requests := &fakeCommenter{}, &fakeApprovalRequester{}
		a.h.SetWriteTools(&fakeConfirmer{}, comments)
		a.h.SetProposalTools(requests, "https://openctem.example")
		if ask, text := a.call(reader(), tool, c.args); ask != c.want {
			t.Errorf("%s asks for %q, want %q: %s", tool, ask, c.want, text)
		}
		if len(comments.added)+len(requests.got) != 0 {
			t.Errorf("%s changed something", tool)
		}
	}
}

// A client that asks for exactly what the challenge names keeps what it has,
// apart from what it could not use any more.
func TestMCPChallenge_RepeatsWhatTheConnectionHas(t *testing.T) {
	has := func(scopes ...mcpoauth.Scope) *mcpoauthapp.Principal {
		p := reader()
		p.Scopes = append(scopes, mcpoauth.ScopeWorkTake)
		return p
	}
	a := newAsking(t)
	p := has(mcpoauth.ScopeAssetsRead, mcpoauth.ScopeFindingsRead, mcpoauth.ScopePentestDraft)
	if ask, _ := a.call(p, "add_finding_comment", commentArgs); ask != "mcp:assets.read mcp:findings.comment mcp:findings.read mcp:pentest.draft" {
		t.Errorf("asks for %q", ask)
	}

	a = newAsking(t)
	a.policy = tenant.MCPSettings{Scopes: []string{"mcp:findings.read", "mcp:findings.comment"}}
	if ask, _ := a.call(p, "add_finding_comment", commentArgs); ask != "mcp:findings.comment mcp:findings.read" {
		t.Errorf("with a narrower policy it asks for %q", ask)
	}

	a = newAsking(t)
	p.HeldAll, p.Held = false, []string{"findings:read", "findings:comment"}
	if ask, _ := a.call(p, "add_finding_comment", commentArgs); ask != "mcp:findings.comment mcp:findings.read" {
		t.Errorf("for a person who lost rights it asks for %q", ask)
	}
}

// A tool that also wants a kind of access asks for one that opens it, also when
// the connection has the permission through something else, and not for one
// that gives the permission alone.
func TestMCPChallenge_ToolThatWantsAKindOfAccess(t *testing.T) {
	const tool = "update_findings"
	worker := func(held ...string) *mcpoauthapp.Principal {
		p := reader()
		p.Scopes = []mcpoauth.Scope{mcpoauth.ScopeWork}
		p.Permissions = []string{"findings:comment", "findings:fix_apply"}
		if len(held) > 0 {
			p.HeldAll, p.Held = false, held
		}
		return p
	}
	a := newAsking(t)
	if text := a.list(worker())[toolChangeWith]; text == "" {
		t.Error("the runner is not listed")
	}
	if ask, text := a.call(worker(), tool, `{}`); ask != "mcp:findings.work mcp:work" || !strings.Contains(text, "The user may do this; only this connection was not allowed to.") {
		t.Errorf("with everyday work: %q %s", ask, text)
	}

	// Somebody who may only report fixes holds nothing "work on findings"
	// stands for: only the wide scope opens the tool for them.
	a = newAsking(t)
	fixer := worker("findings:read", "findings:comment", "findings:fix_apply")
	if ask, text := a.call(fixer, tool, `{}`); ask != "mcp:work mcp:write" {
		t.Errorf("a fixer: %q %s", ask, text)
	}

	// The organization took it off its list: nobody is asked, and a connection
	// that has it may not use it through the permission of another scope.
	for _, had := range []mcpoauth.Scope{mcpoauth.ScopeFindingsRead, mcpoauth.ScopeFindingsWork} {
		a = newAsking(t)
		a.policy = tenant.MCPSettings{Scopes: []string{"mcp:findings.read", "mcp:work"}}
		p := worker()
		p.Scopes = append(p.Scopes, had)
		if ask, text := a.call(p, tool, `{}`); ask != "" || !strings.Contains(text, "their organization does not let AI applications do it") {
			t.Errorf("not offered, with %s: %q %s", had, ask, text)
		}
	}
}

// No scope helps: the answer says whose gap it is, and asks for nothing.
func TestMCPChallenge_OnlyWhenAScopeHelps(t *testing.T) {
	a := newAsking(t)
	a.policy = tenant.MCPSettings{Scopes: []string{"mcp:read"}}
	if ask, text := a.call(reader(), "add_finding_comment", commentArgs); ask != "" || !strings.Contains(text, "their organization does not let AI applications use it") {
		t.Errorf("the organization: %q %s", ask, text)
	}
	a = newAsking(t)
	p := reader()
	p.HeldAll, p.Held = false, []string{"findings:read"}
	if ask, text := a.call(p, "add_finding_comment", commentArgs); ask != "" || !strings.Contains(text, "does not have this right") {
		t.Errorf("the person: %q %s", ask, text)
	}
}

// An application that calls again without the scope is told in words: it does
// not send its person to the consent page over and over. Another person,
// organization, application or scope is asked on its own.
func TestMCPChallenge_AsksOnce(t *testing.T) {
	a := newAsking(t)
	if ask, _ := a.call(reader(), "add_finding_comment", commentArgs); ask == "" {
		t.Fatal("the first call does not ask")
	}
	for range 3 {
		if ask, text := a.call(reader(), "add_finding_comment", commentArgs); ask != "" || !strings.Contains(text, saysTheyMay) || !strings.Contains(text, saysReconnect+" (Settings, Outside AI apps (MCP)) and allows mcp:findings.comment.") {
			t.Fatalf("again: %q %s", ask, text)
		}
		// It opens like every other answer: what came of the call, in a word and
		// in a sentence.
		if _, text := a.call(reader(), "add_finding_comment", commentArgs); !strings.Contains(text, `{\"state\":\"refused\",\"say\":\"NOT DONE.`) {
			t.Fatalf("the refusal does not say what came of it: %s", text)
		}
	}
	if ask, _ := a.call(reader(), "report_fix", `{}`); ask == "" {
		t.Error("another scope is not asked for")
	}
	other := reader()
	other.ClientID = "https://other.example/c.json"
	if ask, _ := a.call(other, "add_finding_comment", commentArgs); ask == "" {
		t.Error("another application is not asked")
	}
	// Through the runner the second answer is the same one, not "no such tool".
	if ask, text := a.call(reader(), toolChangeWith, `{"tool":"add_finding_comment","arguments":`+commentArgs+`}`); ask != "" || !strings.Contains(text, saysTheyMay) {
		t.Errorf("through the runner: %q %s", ask, text)
	}
}

// A person who was asked and chose "Read only" is not asked again at once: the
// new connection counts with the one before it.
func TestMCPChallenge_PersonChoseReadOnly(t *testing.T) {
	a := newAsking(t)
	if ask, _ := a.call(reader(), "add_finding_comment", commentArgs); ask == "" {
		t.Fatal("the first call does not ask")
	}
	again := reader()
	again.GrantID = "66666666-6666-6666-6666-666666666666"
	for range 3 {
		if ask, text := a.call(again, "add_finding_comment", commentArgs); ask != "" || !strings.Contains(text, saysTheyMay) {
			t.Fatalf("asked again: %q %s", ask, text)
		}
	}
}

// When it cannot be counted, the answer is the ordinary refusal.
func TestMCPChallenge_CountUnavailable(t *testing.T) {
	a := newAsking(t)
	a.h.SetChallengeLimit(brokenCounter{})
	if ask, text := a.call(reader(), "add_finding_comment", commentArgs); ask != "" || !strings.Contains(text, saysTheyMay) {
		t.Errorf("%q %s", ask, text)
	}
}
