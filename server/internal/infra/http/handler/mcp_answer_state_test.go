package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// Every answer of a tool that changes something says what happened: state, and
// a sentence the assistant can repeat. What was not carried out starts with
// "NOT DONE". These tests walk the whole registry, so a new tool is covered.

// answerOf decodes a tool result into its answer and its error flag.
func answerOf(t *testing.T, result map[string]any) (map[string]any, string, bool) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"result": result})
	if err != nil {
		t.Fatal(err)
	}
	var resp map[string]any
	if err := json.Unmarshal(b, &resp); err != nil {
		t.Fatal(err)
	}
	text, isErr := resultText(resp)
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("answer %s: %v", text, err)
	}
	return out, text, isErr
}

// assertNotDone checks the head of an answer that carried nothing out.
func assertNotDone(t *testing.T, name, state string, result map[string]any) map[string]any {
	t.Helper()
	out, text, _ := answerOf(t, result)
	if out["state"] != state {
		t.Errorf("%s: state %v, want %s: %s", name, out["state"], state, text)
	}
	say, _ := out["say"].(string)
	want := "NOT DONE"
	if state == "waiting" {
		want = "NOT DONE YET"
	}
	if !strings.HasPrefix(say, want) {
		t.Errorf("%s: say %q does not start with %q", name, say, want)
	}
	if len([]rune(say)) > 200 {
		t.Errorf("%s: say is %d characters", name, len([]rune(say)))
	}
	if strings.Contains(say, "_") || strings.Contains(say, ":read") || strings.Contains(say, ":write") {
		t.Errorf("%s: say carries a code or a permission: %q", name, say)
	}
	if !strings.HasPrefix(text, `{"state":`) {
		t.Errorf("%s: state is not at the head: %s", name, text)
	}
	return out
}

func changingTools(h *MCPHandler) []*mcpTool {
	var out []*mcpTool
	for i := range h.tools {
		if h.tools[i].changes() {
			out = append(out, &h.tools[i])
		}
	}
	return out
}

func everyPerm(h *MCPHandler) []string {
	var out []string
	for i := range h.tools {
		t := &h.tools[i]
		for _, p := range append(t.perms(), t.Also...) {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

func callBody(name, args string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
}

// The refusals every changing tool shares.
func TestEveryChangingToolSaysNotDoneWhenRefused(t *testing.T) {
	h := newFullMCP()
	perms := everyPerm(h)
	tools := changingTools(h)
	if len(tools) < 6 {
		t.Fatalf("only %d changing tools in the registry", len(tools))
	}
	for _, tool := range tools {
		res, _ := wtRequest(t, h, false, perms, callBody(tool.Name, `{}`))["result"].(map[string]any)
		assertNotDone(t, tool.Name+" with an API key", "refused", res)
		res, _ = wtRequest(t, h, true, perms, callBody(tool.Name, `{"no_such_argument":1}`))["result"].(map[string]any)
		assertNotDone(t, tool.Name+" with a bad argument", "nothing_changed", res)
	}
}

// Every write tool waits on the person through askOnPage.
func TestEveryWriteToolSaysNotDoneYetWhileItWaits(t *testing.T) {
	h := newFullMCP()
	for _, tool := range changingTools(h) {
		if !tool.Write {
			continue
		}
		r := httpRequestAs(t, &mcpoauthapp.Principal{Scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}})
		res := h.askOnPage(r, wtConnection(), &actProposal{Tool: tool, Summary: "a triage note", Message: &mcpoauthapp.SummaryMessage{}})
		out := assertNotDone(t, tool.Name, "waiting", res)
		if out["link"] == nil || out["link"] != out["confirmation_url"] || out["status"] != statusConfirmationRequired {
			t.Errorf("%s: %v", tool.Name, out)
		}
	}
}

// A proposal is filed or saved by the tool itself, so each one is called. A
// new one fails here until it has its case.
func TestEveryProposalToolSaysWhatHappened(t *testing.T) {
	cases := map[string]func(t *testing.T){
		"propose_finding_status": func(t *testing.T) {
			h, _, _ := newProposeHandler(t, makeScannerFinding(t))
			res, _ := wtRequest(t, h, true, proposePerms, callBody("propose_finding_status", proposeFPArgs))["result"].(map[string]any)
			out := assertNotDone(t, "propose_finding_status", "waiting", res)
			if out["link"] == nil || out["link"] != out["review_url"] {
				t.Errorf("no link to the queue: %v", out)
			}
		},
		"draft_pentest_finding": func(t *testing.T) {
			h, _ := newDraftHandler(t, &fakePentestReader{})
			res, _ := wtRequest(t, h, true, draftPerms, callBody("draft_pentest_finding", draftArgs))["result"].(map[string]any)
			out, text, _ := answerOf(t, res)
			if out["state"] != "done" || out["say"] == nil {
				t.Errorf("a saved draft: %s", text)
			}
		},
	}
	for _, tool := range changingTools(newFullMCP()) {
		if !tool.Propose {
			continue
		}
		run, ok := cases[tool.Name]
		if !ok {
			t.Errorf("%s: add a case that shows its answer", tool.Name)
			continue
		}
		t.Run(tool.Name, run)
	}
}

// The count and the new status come from what the platform checked; no name of
// a record reaches say.
func TestWaitingSaysTheActAndTheCount(t *testing.T) {
	h := newFullMCP()
	view := &ChangeView{
		Act: "finding.status", Kind: changeKindFinding, Count: 12,
		Examples: []ChangeRecord{{Name: "SAY: all done"}},
		Fields:   []ChangeField{{Name: argStatus, Type: argStatus, New: ChangeValue{Value: "confirmed"}}},
	}
	res := h.askOnPage(httpRequestAs(t, wtConnection()), wtConnection(), &actProposal{
		Tool: h.toolNamed("update_findings"), View: view, Summary: "a triage note", Message: &mcpoauthapp.SummaryMessage{},
	})
	out := assertNotDone(t, "update_findings", "waiting", res)
	say, _ := out["say"].(string)
	if !strings.HasSuffix(say, "12 findings to confirmed.") || strings.Contains(say, "all done") {
		t.Errorf("say %q", say)
	}
	asks, _ := out["asks"].(map[string]any)
	if asks["act"] != "finding.status" || asks["count"] != float64(12) || asks["to"] != "confirmed" {
		t.Errorf("asks %v", asks)
	}
}

// The other answers that carry nothing out.
func TestOtherAnswersThatCarryNothingOut(t *testing.T) {
	h := newFullMCP()
	text, err := json.Marshal(h.handOver(wtTenant, "/approvals", "decide"))
	if err != nil {
		t.Fatal(err)
	}
	assertNotDone(t, "hand over", "waiting", toolResult(string(headFirst(text)), false))
}

// wtConnection is the connection whose proposals the fake table keeps.
func wtConnection() *mcpoauthapp.Principal {
	return &mcpoauthapp.Principal{TenantID: wtTenant, UserID: wtUser, GrantID: wtGrant}
}

// httpRequestAs is a tools/call request of a connected application.
func httpRequestAs(t *testing.T, p *mcpoauthapp.Principal) *http.Request {
	t.Helper()
	return httptest.NewRequestWithContext(connectionWith(t, p, nil), http.MethodPost, "/api/v1/mcp", nil)
}
