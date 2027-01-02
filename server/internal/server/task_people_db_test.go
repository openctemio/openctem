package server

// Remediation tasks and the people around them, through the real routes and
// the MCP endpoint: what a task lets a person read and for how long, how
// people are named, and what "report a fix" does on a finding nobody has
// confirmed.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// namedUser renames a person's account and gives it an address.
func (r *mcpPermRig) namedUser(id, name, email string) {
	r.exec(`UPDATE users SET name = $2, email = $3 WHERE id = $1`, id, name, email)
}

func (r *mcpPermRig) taskVersion(task string) int {
	r.t.Helper()
	var v int
	if err := r.db.QueryRowContext(r.t.Context(), `SELECT version FROM remediation_tasks WHERE id = $1`, task).Scan(&v); err != nil {
		r.t.Fatal(err)
	}
	return v
}

// readsFinding is every way p reads the finding: the API, its list, the task's
// findings and the MCP tool.
func (r *mcpPermRig) readsFinding(p mcpPerson, task, finding string) map[string]bool {
	r.t.Helper()
	code, _ := r.call(p.web, http.MethodGet, "/api/v1/findings/"+finding, nil)
	list, body := r.call(p.web, http.MethodGet, "/api/v1/findings?per_page=100", nil)
	if list != http.StatusOK {
		r.t.Fatalf("list findings: %d %.300s", list, body)
	}
	of, members := r.call(p.web, http.MethodGet, "/api/v1/remediation/tasks/"+task+"/members", nil)
	app := r.act(p, "get_finding", map[string]any{"finding_id": finding})
	return map[string]bool{
		"api":     code == http.StatusOK,
		"list":    strings.Contains(body, finding),
		"members": of == http.StatusOK && strings.Contains(members, finding),
		"mcp":     strings.Contains(app, finding) && !strings.Contains(app, "not_found"),
	}
}

func TestAccessThroughATaskEndsWithTheTask(t *testing.T) {
	r := newMCPRequestRig(t)
	other := r.person(r.tenantA, r.slugA, "fixer", workScopes...)

	change := func(task string, body map[string]any) {
		t.Helper()
		body["version"] = r.taskVersion(task)
		if code, out := r.call(r.tokenA, http.MethodPatch, "/api/v1/remediation/tasks/"+task, body); code != http.StatusOK {
			t.Fatalf("change the task: %d %.400s", code, out)
		}
	}
	cases := map[string]struct {
		team bool
		end  func(p mcpPerson, task, team string)
	}{
		"handed over": {end: func(_ mcpPerson, task, _ string) {
			change(task, map[string]any{"assignee_user_id": other.id.String(), "confirm_owner_access": true})
		}},
		"canceled": {end: func(_ mcpPerson, task, _ string) { change(task, map[string]any{"cancel": true, "note": "not needed"}) }},
		"left the team": {team: true, end: func(p mcpPerson, _, team string) {
			if code, out := r.call(r.tokenA, http.MethodDelete, "/api/v1/groups/"+team+"/members/"+p.id.String(), nil); code >= 300 {
				t.Fatalf("leave the team: %d %.400s", code, out)
			}
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
			// A finding on an asset p has no access to.
			finding := r.inProgress(r.assetOut, r.userA.String())
			task := r.seedTaskFor(finding, p.id.String(), "patch "+name)
			team := ""
			if c.team {
				team = r.uid()
				r.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, $3, $3)`, team, r.tenantA.String(), "team-"+team)
				r.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, team, p.id.String())
				r.exec(`UPDATE remediation_tasks SET assignee_user_id = NULL, assignee_group_id = $2 WHERE id = $1`, task, team)
			}
			// The relation opens the finding itself and the task's findings; the
			// general list stays the asset scope's.
			held := r.readsFinding(p, task, finding)
			for _, way := range []string{"api", "members"} {
				if !held[way] {
					t.Fatalf("while the task is theirs, %s refuses the finding", way)
				}
			}
			c.end(p, task, team)
			for way, ok := range r.readsFinding(p, task, finding) {
				if ok {
					t.Errorf("after the task was %s, %s still reads the finding", name, way)
				}
			}
		})
	}
}

func TestOwnerCandidatesKeepAddressesFromThoseWhoMayNotReadMembers(t *testing.T) {
	r := newMCPRequestRig(t)
	lead := r.person(r.tenantA, r.slugA, "fix_lead", workScopes...)
	boss := r.person(r.tenantA, r.slugA, "admin", workScopes...)
	colleague := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	r.namedUser(colleague.id.String(), "Colleague Nine", "dev@"+colleague.id.String()+".test")
	bare := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	r.namedUser(bare.id.String(), "ada@"+bare.id.String()+".test", "ada@"+bare.id.String()+".test")
	task := r.seedTaskFor(r.findingIn, colleague.id.String(), "patch it")

	type answer struct {
		Candidates []map[string]any `json:"candidates"`
	}
	ask := func(p mcpPerson, query string) (answer, string) {
		t.Helper()
		code, body := r.call(p.web, http.MethodGet, "/api/v1/remediation/tasks/"+task+"/owner-candidates"+query, nil)
		if code != http.StatusOK {
			t.Fatalf("candidates %q: %d %.400s", query, code, body)
		}
		var out answer
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out, body
	}
	has := func(a answer, id string) map[string]any {
		for _, c := range a.Candidates {
			if c["id"] == id {
				return c
			}
		}
		return nil
	}

	all, body := ask(lead, "")
	if has(all, colleague.id.String()) == nil || strings.Contains(body, "@") || strings.Contains(body, `"email"`) {
		t.Errorf("an address is in the list of somebody who may not read members: %.600s", body)
	}
	if got, _ := ask(lead, "?q=dev@"); has(got, colleague.id.String()) != nil {
		t.Error("a search by address found a person")
	}
	if got, _ := ask(lead, "?q=C"); has(got, colleague.id.String()) != nil {
		t.Error("one character searched")
	}
	if got, _ := ask(lead, "?q=Colleague"); has(got, colleague.id.String()) == nil {
		t.Error("a search by name found nobody")
	}
	if got, _ := ask(lead, "?q=ada@"); has(got, bare.id.String()) != nil {
		t.Error("an account named by its address was found by the address")
	}
	if got, _ := ask(lead, "?q=ada@"+bare.id.String()+".test"); has(got, bare.id.String()) != nil {
		t.Error("the picker found an account by its whole address")
	}

	got, _ := ask(boss, "?q=dev@")
	if c := has(got, colleague.id.String()); c == nil || c["email"] != "dev@"+colleague.id.String()+".test" {
		t.Errorf("with the right to read members: %v", c)
	}
	if code, _ := r.call(r.tokenB, http.MethodGet, "/api/v1/remediation/tasks/"+task+"/owner-candidates", nil); code != http.StatusNotFound {
		t.Errorf("another organization: %d, want 404", code)
	}
}

func TestFindingTimelineNamesPeopleWithoutAddresses(t *testing.T) {
	r := newMCPRequestRig(t)
	reader := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	writer := r.person(r.tenantA, r.slugA, "member", workScopes...)
	address := "writer@" + writer.id.String() + ".test"
	r.namedUser(writer.id.String(), address, address)
	// One entry a person wrote, one an AI application wrote for them.
	for source, meta := range map[string]string{"ui": `{}`, "mcp": `{"client_name":"Desk"}`} {
		r.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source, source_metadata)
			VALUES ($1, $2, 'status_changed', 'user', $3, '{"old_status":"new","new_status":"confirmed"}', $4, $5)`,
			r.tenantA.String(), r.findingIn, writer.id.String(), source, meta)
	}
	code, body := r.call(reader.web, http.MethodGet, "/api/v1/findings/"+r.findingIn+"/activities", nil)
	if code != http.StatusOK || !strings.Contains(body, writer.id.String()) {
		t.Fatalf("timeline: %d %.400s", code, body)
	}
	if strings.Contains(body, address) {
		t.Errorf("the API timeline carries an address: %.900s", body)
	}
	r.allowDetails(r.tenantA, reader)
	app := r.act(reader, "get_finding", map[string]any{"finding_id": r.findingIn, "include": []string{"history", "comments"}})
	if !strings.Contains(app, `"history"`) || strings.Contains(app, address) {
		t.Errorf("the MCP history: %s", app)
	}
}

func TestMCP_ReportFixNeverConfirms(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	// A new connection follows its person; the rig stores the older kind.
	r.exec(`UPDATE mcp_oauth_grants SET reach_follows_person = true WHERE user_id = $1`, p.id.String())
	confirmed := r.seedFinding(r.tenantA, r.assetIn)
	fresh := r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, fresh)
	task := r.seedTaskFor(confirmed, p.id.String(), "patch it")
	r.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
		VALUES ($1, $2, $3, 'primary', 'manual')`, r.tenantA.String(), task, fresh)
	confirmEntries := func() string {
		return r.one(`SELECT count(*)::text FROM finding_activities WHERE finding_id = $1 AND changes->>'new_status' = 'confirmed'`, fresh)
	}

	out := r.confirmed(p, "report_fix", map[string]any{"finding_ids": []string{fresh}, "note": "patched"})
	if r.statusOf(fresh) != "new" || !strings.Contains(out, "wait to be confirmed") {
		t.Errorf("only an unconfirmed finding: %s, %.600s", r.statusOf(fresh), out)
	}
	out = r.confirmed(p, "report_fix", map[string]any{"finding_ids": []string{fresh, confirmed}, "note": "patched"})
	if r.statusOf(fresh) != "new" || r.statusOf(confirmed) != "fix_applied" || !strings.Contains(out, `"waiting_confirmation":1`) || !strings.Contains(out, `"reported":1`) {
		t.Errorf("new %s, confirmed %s: %.900s", r.statusOf(fresh), r.statusOf(confirmed), out)
	}
	if n := confirmEntries(); n != "0" {
		t.Errorf("%s entries confirm the finding in the fixer's name", n)
	}

	// A connection that does not follow its person is not the assignee, as an
	// API key is not.
	other := r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
		VALUES ($1, $2, $3, 'primary', 'manual')`, r.tenantA.String(), task, other)
	before := r.statusOf(other)
	r.exec(`UPDATE mcp_oauth_grants SET reach_follows_person = false, full_data = false WHERE user_id = $1`, p.id.String())
	out = r.confirmed(p, "report_fix", map[string]any{"finding_ids": []string{other}, "note": "patched"})
	if got := r.statusOf(other); got != before {
		t.Errorf("a narrow connection reported through the task: %s, %.600s", got, out)
	}
}

func TestRemediationTaskNamesItsAssignees(t *testing.T) {
	r := newMCPRequestRig(t)
	lead := r.person(r.tenantA, r.slugA, "fix_lead", workScopes...)
	fixer := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	gone := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	r.namedUser(fixer.id.String(), "Lan Pham", "lan@example.org")
	r.namedUser(gone.id.String(), "Gone Person", "gone@example.org")

	team := r.uid()
	r.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Payments team', $3)`, team, r.tenantA.String(), "team-"+team)

	mine := r.seedTaskFor(r.inProgress(r.assetIn, r.userA.String()), fixer.id.String(), "patch one")
	theirs := r.seedTaskFor(r.inProgress(r.assetIn, r.userA.String()), gone.id.String(), "patch two")
	r.exec(`UPDATE remediation_tasks SET assignee_group_id = $2 WHERE id = $1`, mine, team)
	// The person is removed from the organization; the task still holds the id.
	r.exec(`UPDATE tenant_members SET status = 'offboarded' WHERE tenant_id = $1 AND user_id = $2`, r.tenantA.String(), gone.id.String())

	type row struct {
		ID        string `json:"id"`
		Name      string `json:"assignee_name"`
		GroupName string `json:"assignee_group_name"`
	}
	code, body := r.call(lead.web, http.MethodGet, "/api/v1/remediation/tasks?per_page=100", nil)
	if code != http.StatusOK {
		t.Fatalf("list: %d %.300s", code, body)
	}
	if strings.Contains(body, "@") {
		t.Errorf("an address in the task list: %.600s", body)
	}
	var list struct {
		Data []row `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	got := map[string]row{}
	for _, x := range list.Data {
		got[x.ID] = x
	}
	if got[mine].Name != "Lan Pham" || got[mine].GroupName != "Payments team" {
		t.Errorf("assignees = %+v, want Lan Pham and Payments team", got[mine])
	}
	if got[theirs].Name != "" {
		t.Errorf("a removed person is named: %+v", got[theirs])
	}

	code, body = r.call(lead.web, http.MethodGet, "/api/v1/remediation/tasks/"+mine, nil)
	var one row
	if err := json.Unmarshal([]byte(body), &one); err != nil || code != http.StatusOK {
		t.Fatalf("read: %d %v %.300s", code, err, body)
	}
	if one.Name != "Lan Pham" || strings.Contains(body, "@") {
		t.Errorf("task page: name %q, body %.400s", one.Name, body)
	}

	code, body = r.call(r.tokenA, http.MethodPost, "/api/v1/remediation/campaigns",
		map[string]any{"name": "Quarter fixes", "assigned_to": fixer.id.String(), "assigned_team": team})
	if code != http.StatusCreated || !strings.Contains(body, `"assigned_to_name":"Lan Pham"`) ||
		!strings.Contains(body, `"assigned_team_name":"Payments team"`) {
		t.Errorf("campaign owners: %d %.500s", code, body)
	}
}

// The person who gives the work may confirm its new findings in the same
// step, in their own name. Without findings:status the flag is refused and
// nothing is given.
func TestGivingWorkConfirmsOnlyWithTheRight(t *testing.T) {
	r := newMCPRequestRig(t)
	lead := r.person(r.tenantA, r.slugA, "fix_lead", workScopes...)
	member := r.person(r.tenantA, r.slugA, "member", workScopes...)
	fixer := r.person(r.tenantA, r.slugA, "fixer", workScopes...)

	fresh := func() string {
		id := r.seedFinding(r.tenantA, r.assetIn)
		r.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, id)
		return id
	}
	// A task of one confirmed and one new finding.
	newTask := func(title string) (task, finding string) {
		task = r.seedTaskFor(r.seedFinding(r.tenantA, r.assetIn), lead.id.String(), title)
		finding = fresh()
		r.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
			VALUES ($1, $2, $3, 'primary', 'manual')`, r.tenantA.String(), task, finding)
		return task, finding
	}
	assignee := func(task string) string {
		return r.one(`SELECT COALESCE(assignee_user_id::text, '') FROM remediation_tasks WHERE id = $1`, task)
	}
	refused := func(what string, code int, body string) {
		t.Helper()
		if code != http.StatusForbidden || !strings.Contains(body, "findings:status") {
			t.Errorf("%s without findings:status: %d %.300s", what, code, body)
		}
	}

	task, finding := newTask("patch it")
	base := "/api/v1/remediation/tasks/" + task
	give := map[string]any{"version": r.taskVersion(task), "assignee_user_id": fixer.id.String(), "confirm_new": true}

	code, body := r.call(lead.web, http.MethodPatch, base, give)
	refused("edit", code, body)
	if assignee(task) != lead.id.String() || r.statusOf(finding) != "new" {
		t.Errorf("refused, yet assignee %s, status %s", assignee(task), r.statusOf(finding))
	}
	extra := fresh()
	code, body = r.call(lead.web, http.MethodPost, base+"/members",
		map[string]any{"version": r.taskVersion(task), "finding_ids": []string{extra}, "confirm_new": true})
	refused("add findings", code, body)
	code, body = r.call(lead.web, http.MethodPost, base+"/splits",
		map[string]any{"version": r.taskVersion(task), "finding_ids": []string{finding}, "assignee_user_id": fixer.id.String(), "confirm_new": true})
	refused("split", code, body)
	code, body = r.call(lead.web, http.MethodPost, "/api/v1/remediation/tasks",
		map[string]any{"title": "created by the lead", "finding_ids": []string{extra}, "confirm_new": true})
	refused("create", code, body)
	code, body = r.call(lead.web, http.MethodPost, "/api/v1/remediation/suggestions/"+r.uid()+"/approve", map[string]any{"confirm_new": true})
	refused("accept a suggestion", code, body)
	if n := r.one(`SELECT count(*)::text FROM remediation_task_members WHERE finding_id = $1`, extra); n != "0" {
		t.Errorf("refused, yet the finding joined %s tasks", n)
	}

	// Without the tick nothing is confirmed.
	delete(give, "confirm_new")
	if code, body = r.call(lead.web, http.MethodPatch, base, give); code != http.StatusOK || r.statusOf(finding) != "new" {
		t.Fatalf("assign without the tick: %d %s %.300s", code, r.statusOf(finding), body)
	}

	task, finding = newTask("patch the other")
	base = "/api/v1/remediation/tasks/" + task
	code, body = r.call(member.web, http.MethodPatch, base,
		map[string]any{"version": r.taskVersion(task), "assignee_user_id": fixer.id.String(), "confirm_new": true})
	if code != http.StatusOK || !strings.Contains(body, `"confirmed":1`) || r.statusOf(finding) != "confirmed" || assignee(task) != fixer.id.String() {
		t.Fatalf("assign and confirm: %d %s %.600s", code, r.statusOf(finding), body)
	}
	who := r.one(`SELECT actor_id::text FROM finding_activities
		WHERE finding_id = $1 AND changes->>'new_status' = 'confirmed'`, finding)
	if who != member.id.String() {
		t.Errorf("confirmed in the name of %s, want the person who gave the work", who)
	}
	code, body = r.call(fixer.web, http.MethodPost, base+"/resolve",
		map[string]any{"version": r.taskVersion(task), "note": "patched"})
	if code != http.StatusOK || r.statusOf(finding) != "fix_applied" {
		t.Errorf("the fixer reports it: %d %s %.400s", code, r.statusOf(finding), body)
	}
}

// A person who may not report a fix is offered last and says so.
func TestOwnerCandidatesMarkThoseWhoMayOnlyLook(t *testing.T) {
	r := newMCPRequestRig(t)
	lead := r.person(r.tenantA, r.slugA, "fix_lead")
	viewer := r.person(r.tenantA, r.slugA, "viewer")
	fixer := r.person(r.tenantA, r.slugA, "fixer")
	r.exec(`UPDATE users SET name = 'Aaa Look' WHERE id = $1`, viewer.id)
	r.exec(`UPDATE users SET name = 'Zzz Fix' WHERE id = $1`, fixer.id)
	task := r.seedTaskFor(r.seedFinding(r.tenantA, r.assetIn), lead.id.String(), "Patch")

	code, body := r.call(lead.web, http.MethodGet, "/api/v1/remediation/tasks/"+task+"/owner-candidates", "")
	if code != http.StatusOK {
		t.Fatalf("candidates: %d %s", code, body)
	}
	var out struct {
		Candidates []struct {
			Type     string `json:"type"`
			ID       string `json:"id"`
			ViewOnly bool   `json:"view_only"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	at := map[string]int{}
	only := map[string]bool{}
	for i, c := range out.Candidates {
		at[c.ID], only[c.ID] = i, c.ViewOnly
	}
	if !only[viewer.id.String()] || only[fixer.id.String()] {
		t.Fatalf("view_only: viewer %v, fixer %v in %s", only[viewer.id.String()], only[fixer.id.String()], body)
	}
	if at[viewer.id.String()] < at[fixer.id.String()] {
		t.Fatalf("who may only look is listed before who may fix: %s", body)
	}
}
