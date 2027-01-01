package server

// Reading through a connected application over the real endpoint
// (docs/specs/mcp-connected-work.md): get_finding's parts and my_work show
// what the console shows the same person, never more.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// toolText is the text of a tool answer, without the block that names the
// organization, which every answer carries.
func toolText(t *testing.T, body string) string {
	t.Helper()
	var rpc struct {
		Result struct {
			Content []struct{ Text string } `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &rpc); err != nil || len(rpc.Result.Content) != 2 ||
		!strings.Contains(rpc.Result.Content[1].Text, `"organization":`) {
		t.Fatalf("no tool answer: %.600s", body)
	}
	return rpc.Result.Content[0].Text
}

func (r *mcpPermRig) seedTaskFor(finding, assignee, title string) string {
	r.t.Helper()
	id := r.uid()
	r.exec(`INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin)
		VALUES ($1::uuid, $2, 'manual:'||$1::text, 'manual', $3, 'manual')`, id, r.tenantA.String(), title)
	r.exec(`INSERT INTO remediation_tasks (id, tenant_id, action_id, title, member_count, open_count, assignee_user_id, state)
		VALUES ($1, $2, $1, $3, 1, 1, $4, 'open')`, id, r.tenantA.String(), title, assignee)
	r.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
		VALUES ($1, $2, $3, 'primary', 'manual')`, r.tenantA.String(), id, finding)
	return id
}

func TestMCP_FindingPartsStayInsideWhatTheCallerMayRead(t *testing.T) {
	r := newMCPRequestRig(t)
	r.exec(`UPDATE findings SET description = 'hidden-description', snippet = 'hidden-snippet' WHERE id = ANY($1::uuid[])`, "{"+r.findingIn+","+r.findingOut+"}")
	task := r.seedTaskFor(r.findingIn, r.member.String(), "patch the server")
	all := []string{"priority", "moves", "requests", "retests", "ticket", "task", "evidence", "comments"}
	get := func(finding string, perms ...string) string {
		return r.tool("get_finding", map[string]any{"finding_id": finding, "include": all}, perms...)
	}
	// Without the tasks permission the task is refused in words.
	out := get(r.findingIn, "findings:read")
	if strings.Contains(out, task) || !strings.Contains(out, "permission_denied") || !strings.Contains(out, "findings:remediation:read") {
		t.Errorf("task without its permission: %.900s", out)
	}
	out = toolText(t, get(r.findingIn, "findings:read", "findings:remediation:read"))
	for _, want := range []string{task, `"priority":{`, `"moves":[`, `"retests":{"items":[]`, `"ticket":{"items":[]`, `"left_out":[{"part":"evidence","reason":"api_key"},{"part":"comments","reason":"api_key"}]`,
		"http://localhost:3000/findings/" + r.findingIn + "?org=" + r.tenantA.String()} {
		if !strings.Contains(out, want) {
			t.Errorf("get_finding lacks %s: %.1500s", want, out)
		}
	}
	if strings.Contains(out, "hidden-") {
		t.Errorf("text of the finding was sent: %.1500s", out)
	}
	for name, id := range map[string]string{"other organization": r.findingB, "outside the assets": r.findingOut, "missing": r.uid(), "pentest of another campaign": r.foreignPentest()} {
		if out := get(id, "findings:read", "findings:remediation:read"); !strings.Contains(out, "not_found") || strings.Contains(out, "parts") {
			t.Errorf("%s: %.500s", name, out)
		}
	}
}

// foreignPentest is a finding of a campaign the member does not belong to.
func (r *mcpPermRig) foreignPentest() string {
	r.t.Helper()
	campaign, id := r.uid(), r.uid()
	r.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, tlp) VALUES ($1, $2, $3, 'amber')`, campaign, r.tenantA.String(), xoName("campaign"))
	r.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, status, fingerprint, pentest_campaign_id)
		VALUES ($1::uuid, $2, $3, 'pentest', 'manual', 'x', 'foreign-pentest', 'critical', 'confirmed', $1::text, $4)`, id, r.tenantA.String(), r.assetIn, campaign)
	return id
}

func TestMCP_MyWorkEqualsTheInbox(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead, mcpoauth.ScopeFindingsPropose)
	other := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	mine, theirs := r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET assigned_to = $2, sla_deadline = now() + interval '1 day' WHERE id = $1`, mine, p.id.String())
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, theirs, other.id.String())
	r.exec(`UPDATE findings SET title = 'other-organization' WHERE id = $1`, r.findingB)
	for _, f := range []string{mine, theirs} {
		who := map[string]mcpPerson{mine: p, theirs: other}[f]
		if code, body := r.call(who.web, http.MethodPost, "/api/v1/findings/"+f+"/approvals",
			map[string]any{"requested_status": "false_positive", "closure_reason": "detection_error", "justification": "private words"}); code != http.StatusCreated {
			t.Fatalf("request: %d %s", code, body)
		}
	}
	task := r.seedTaskFor(mine, p.id.String(), "patch the server")

	_, body := r.appCall(p, "my_work", map[string]any{})
	var got struct {
		Waiting     json.RawMessage `json:"waiting"`
		Total       int64           `json:"waiting_total"`
		Cursor      string          `json:"cursor"`
		NotIncluded []string        `json:"not_included"`
		Data        struct {
			Findings []struct {
				ID  string `json:"id"`
				URL string `json:"console_url"`
			} `json:"findings"`
			Open []struct {
				Finding string `json:"finding_id"`
				Mine    bool   `json:"requested_by_me"`
			} `json:"requests_open"`
			Decided []any `json:"requests_decided"`
		} `json:"untrusted_data"`
	}
	text := toolText(t, body)
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Data.Findings) != 1 || got.Data.Findings[0].ID != mine || got.Data.Findings[0].URL == "" {
		t.Errorf("findings: %+v", got.Data.Findings)
	}
	if len(got.Data.Open) != 1 || got.Data.Open[0].Finding != mine || !got.Data.Open[0].Mine || len(got.Data.Decided) != 0 {
		t.Errorf("requests: %+v %v", got.Data.Open, got.Data.Decided)
	}
	if strings.Contains(text, theirs) || strings.Contains(text, "other-organization") || strings.Contains(text, "private words") || strings.Contains(text, "to_decide") {
		t.Errorf("my_work shows what is not this person's: %.2000s", text)
	}
	// Tasks and campaigns are not in this connection's scopes: named, not empty.
	if strings.Contains(text, task) || strings.Join(got.NotIncluded, ",") != "tasks,campaigns" {
		t.Errorf("not_included %v: %.1500s", got.NotIncluded, text)
	}
	// The counts are the Inbox's; it also counts the tasks this connection
	// has no scope for.
	code, rest := r.call(p.web, http.MethodGet, "/api/v1/me/inbox/summary", nil)
	var inbox struct {
		Queues map[string]int64 `json:"queues"`
	}
	if err := json.Unmarshal([]byte(rest), &inbox); err != nil || code != http.StatusOK {
		t.Fatalf("inbox: %d %s", code, rest)
	}
	var waiting map[string]int64
	if err := json.Unmarshal(got.Waiting, &waiting); err != nil {
		t.Fatal(err)
	}
	if inbox.Queues["tasks"] != 1 {
		t.Fatalf("inbox %v", inbox.Queues)
	}
	delete(inbox.Queues, "tasks")
	if len(waiting) != len(inbox.Queues) {
		t.Errorf("counts %v, inbox %v", waiting, inbox.Queues)
	}
	for k, n := range inbox.Queues {
		if waiting[k] != n {
			t.Errorf("%s: %d, inbox %d", k, waiting[k], n)
		}
	}

	// Once decided it leaves the open ones, and since narrows the decided ones.
	r.exec(`UPDATE finding_status_approvals SET status = 'rejected', rejected_by = $2, rejected_at = now() - interval '2 days' WHERE finding_id = $1`, mine, r.userA.String())
	_, body = r.appCall(p, "my_work", map[string]any{})
	if out := toolText(t, body); !strings.Contains(out, `"requests_open":[]`) || !strings.Contains(out, `"status":"rejected"`) {
		t.Errorf("a decided request: %.1500s", out)
	}
	_, body = r.appCall(p, "my_work", map[string]any{"since": got.Cursor})
	if out := toolText(t, body); !strings.Contains(out, `"requests_decided":[]`) {
		t.Errorf("since: %.1500s", out)
	}
}

// A person who may approve reads through their application the same requests
// that wait for them on the page, and the application still cannot decide them.
func TestMCP_MyWorkShowsTheRequestsThePersonMayDecide(t *testing.T) {
	r := newMCPRequestRig(t)
	approver := r.person(r.tenantA, r.slugA, "admin", mcpoauth.ScopeFindingsRead)
	asker := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	theirs, own := r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn)
	waiting := r.requestBy(asker, theirs)
	r.exec(`INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, requested_by, justification, status)
		VALUES ($1, $2, $3, 'false_positive', $4, 'mine', 'pending')`, r.uid(), r.tenantA.String(), own, approver.id.String())

	type answer struct {
		NotIncluded []string         `json:"not_included"`
		Note        string           `json:"to_decide_note"`
		Waiting     map[string]int64 `json:"waiting"`
		Data        struct {
			ToDecide []struct {
				ID      string `json:"id"`
				Finding string `json:"finding_id"`
				URL     string `json:"console_url"`
			} `json:"to_decide"`
		} `json:"untrusted_data"`
	}
	ask := func(p mcpPerson) (a answer) {
		t.Helper()
		_, body := r.appCall(p, "my_work", map[string]any{})
		if err := json.Unmarshal([]byte(toolText(t, body)), &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	got := ask(approver)
	if len(got.Data.ToDecide) != 1 || got.Data.ToDecide[0].ID != waiting || got.Data.ToDecide[0].Finding != theirs || got.Data.ToDecide[0].URL == "" {
		t.Errorf("to_decide: %+v", got.Data.ToDecide)
	}
	if got.Waiting["review"] != 1 || got.Note == "" || strings.Contains(strings.Join(got.NotIncluded, ","), "to_decide") {
		t.Errorf("counts %v, note %q, not_included %v", got.Waiting, got.Note, got.NotIncluded)
	}
	if got := ask(asker); len(got.Data.ToDecide) != 0 || got.Note != "" || got.Waiting["review"] != 0 {
		t.Errorf("a person who may not approve: %+v", got)
	}
	// Reading is all: the application's token decides nothing.
	if code, _ := r.call(approver.app, http.MethodPost, "/api/v1/approvals/"+waiting+"/approve", map[string]any{}); code < 400 {
		t.Errorf("the application's token approved: %d", code)
	}
	if s := r.one(`SELECT status FROM finding_status_approvals WHERE id = $1`, waiting); s != "pending" {
		t.Errorf("the request is %s", s)
	}
}

func TestMCP_ListFindingsCountsWhatThePageLeavesOut(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	closed := r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`, closed)
	hidden := r.seedFinding(r.tenantA, r.assetOut)
	r.exec(`UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`, hidden)
	_, body := r.appCall(p, "list_findings", map[string]any{})
	out := toolText(t, body)
	if strings.Contains(out, closed) || !strings.Contains(out, r.findingIn) || !strings.Contains(out, `"closed":1`) {
		t.Errorf("the default list: %.1500s", out)
	}
	_, body = r.appCall(p, "list_findings", map[string]any{"state": "closed"})
	if out := toolText(t, body); !strings.Contains(out, closed) || strings.Contains(out, hidden) {
		t.Errorf("state=closed: %.1500s", out)
	}
	var n int
	if err := r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE actor_id = $1 AND action = 'mcp.tool_called'`, p.id.String()).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d audit entries (%v), want 2", n, err)
	}
}
