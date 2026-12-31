package server

// Tasks and the state of requests through a connected application, over the
// real endpoint (docs/specs/mcp-connected-work.md, R19 to R23).

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

func TestMCP_TasksStayInsideWhatTheCallerMayRead(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead, mcpoauth.ScopeTasksRead)
	other := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	seen, theirs := r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn)
	mine := r.seedTaskFor(seen, p.id.String(), "mine to fix")
	second := r.seedTaskFor(theirs, other.id.String(), "someone else's")
	hidden := r.seedTaskFor(r.findingOut, other.id.String(), "hidden-title")
	r.exec(`UPDATE remediation_tasks SET description = 'private words' WHERE tenant_id = $1`, r.tenantA.String())
	call := func(tool string, args map[string]any) string {
		_, body := r.appCall(p, tool, args)
		return toolText(t, body)
	}
	if out := call("list_tasks", map[string]any{}); !strings.Contains(out, mine) || strings.Contains(out, second) || strings.Contains(out, hidden) || !strings.Contains(out, `"total":1`) {
		t.Errorf("own tasks: %.1200s", out)
	}
	out := call("list_tasks", map[string]any{"assignee": "all"})
	if !strings.Contains(out, mine) || !strings.Contains(out, second) || strings.Contains(out, hidden) || strings.Contains(out, "hidden-title") {
		t.Errorf("all tasks: %.1200s", out)
	}
	if out := call("list_tasks", map[string]any{"state": "done"}); !strings.Contains(out, `"tasks":[]`) {
		t.Errorf("done tasks: %.800s", out)
	}
	one := call("get_task", map[string]any{"task_id": mine})
	for _, want := range []string{seen, `"left_out":["description","notes"]`, `"tickets":{"items":[],"total":0}`, "/findings/" + seen + "?org="} {
		if !strings.Contains(one, want) {
			t.Errorf("get_task lacks %s: %.1200s", want, one)
		}
	}
	if strings.Contains(out+one, "private words") {
		t.Error("the task's description was sent")
	}
	missing := call("get_task", map[string]any{"task_id": r.uid()})
	if out := call("get_task", map[string]any{"task_id": hidden}); out != missing || !strings.Contains(out, "not_found") {
		t.Errorf("hidden task %s, missing one %s", out, missing)
	}
}

// A connection made before the scope existed is asked for it when its person
// may read tasks, and refused when they may not.
func TestMCP_TasksHaveTheirOwnScope(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	code, body := r.appCall(p, "list_tasks", map[string]any{})
	if code != http.StatusForbidden || !strings.Contains(body, "mcp:tasks.read") {
		t.Errorf("without the scope: %d %.500s", code, body)
	}
	if out := r.tool("list_tasks", map[string]any{}, "findings:read"); !strings.Contains(out, "permission_denied") {
		t.Errorf("without the permission: %.500s", out)
	}
}

func TestMCP_StatusOfARequest(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead, mcpoauth.ScopeFindingsPropose)
	foreign := r.person(r.tenantB, r.slugB, "fixer", mcpoauth.ScopeFindingsRead)
	if code, body := r.call(p.web, http.MethodPost, "/api/v1/findings/"+r.findingIn+"/approvals",
		map[string]any{"requested_status": "false_positive", "closure_reason": "detection_error", "justification": "private words"}); code != http.StatusCreated {
		t.Fatalf("request: %d %s", code, body)
	}
	var id string
	if err := r.db.QueryRowContext(t.Context(), `SELECT id::text FROM finding_status_approvals WHERE finding_id = $1`, r.findingIn).Scan(&id); err != nil {
		t.Fatal(err)
	}
	ask := func(who mcpPerson, id string) string {
		_, body := r.appCall(who, "get_status", map[string]any{"kind": "request", "id": id})
		return toolText(t, body)
	}
	if out := ask(p, id); !strings.Contains(out, `"status":"pending"`) || !strings.Contains(out, `"poll_after_seconds":900`) || strings.Contains(out, "private words") {
		t.Errorf("pending: %.900s", out)
	}
	r.exec(`UPDATE finding_status_approvals SET status = 'rejected', rejected_by = $2, rejected_at = now(), rejection_reason = 'their words' WHERE id = $1`, id, r.userA.String())
	if out := ask(p, id); !strings.Contains(out, `"status":"rejected"`) || strings.Contains(out, "poll_after") || strings.Contains(out, "their words") {
		t.Errorf("rejected: %.900s", out)
	}
	missing := ask(p, r.uid())
	if out := ask(foreign, id); out != missing || !strings.Contains(out, "not_found") {
		t.Errorf("another organization: %s, missing: %s", out, missing)
	}
	// The same request once its finding is on an asset the person has no access to.
	r.exec(`UPDATE findings SET asset_id = $2 WHERE id = $1`, r.findingIn, r.assetOut)
	if out := ask(p, id); out != missing {
		t.Errorf("out of the person's assets: %s", out)
	}
}

func TestMCP_StatusOfAConfirmationIsForItsConnection(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead, mcpoauth.ScopeFindingsComment)
	r.asking(p)
	_, body := r.appCall(p, "add_finding_comment", map[string]any{"finding_id": r.findingIn, "content": "looks real"})
	var asked struct {
		ID string `json:"confirmation_id"`
	}
	if err := json.Unmarshal([]byte(toolText(t, body)), &asked); err != nil || asked.ID == "" {
		t.Fatalf("no confirmation: %.600s", body)
	}
	status := func(who mcpPerson) string {
		_, body := r.appCall(who, "get_status", map[string]any{"kind": "confirmation", "id": asked.ID})
		return toolText(t, body)
	}
	if out := status(p); !strings.Contains(out, `"status":"pending"`) || strings.Contains(out, "looks real") {
		t.Errorf("pending: %.600s", out)
	}
	// Another application of the same person.
	if out := status(mcpPerson{id: p.id, app: r.connect(r.tenantA, p.id, mcpoauth.ScopeFindingsRead)}); !strings.Contains(out, "not_found") {
		t.Errorf("another connection: %.600s", out)
	}
	r.exec(`UPDATE mcp_action_confirmations SET expires_at = now() - interval '1 second' WHERE id = $1`, asked.ID)
	if out := status(p); !strings.Contains(out, `"status":"expired"`) {
		t.Errorf("expired: %.600s", out)
	}
	// Confirmed: it runs, and then there is a result.
	r.exec(`UPDATE mcp_action_confirmations SET status = 'used', decided_at = now() WHERE id = $1`, asked.ID)
	if out := status(p); !strings.Contains(out, `"status":"running"`) {
		t.Errorf("running: %.600s", out)
	}
	r.exec(`UPDATE mcp_action_confirmations SET decided_at = now() - interval '10 minutes', expires_at = now() + interval '1 hour' WHERE id = $1`, asked.ID)
	if out := status(p); !strings.Contains(out, `"status":"unknown"`) {
		t.Errorf("stopped in between: %.600s", out)
	}
	r.exec(`UPDATE mcp_action_confirmations SET result = '{"outcome":"done","answer":{"comment_id":"c-1"}}' WHERE id = $1`, asked.ID)
	if out := status(p); !strings.Contains(out, `"status":"used"`) || !strings.Contains(out, "c-1") {
		t.Errorf("used: %.600s", out)
	}
	var n int
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM finding_comments WHERE finding_id = $1`, r.findingIn).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d comments were written by asking (%v)", n, err)
	}
}
