package server

// list_remediation_groups says how far the work on each group is, and
// save_tasks makes and changes remediation tasks with the rules of the task
// routes. Real router, OAuth tokens, services and database.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
)

const taskKey = "pkg:maven/org.example/logging@2.0"

type taskRig struct {
	*mcpPermRig
	p mcpPerson
	// Findings of one group: two the person may put in a task, one already in
	// a task and one with an issue of its own.
	free, fresh, taken, ticketed string
	task                         string
}

func newTaskRig(t *testing.T) *taskRig {
	r := &taskRig{mcpPermRig: newMCPRequestRig(t)}
	r.p = r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	r.free, r.fresh = r.keyed(r.assetIn), r.keyed(r.assetIn)
	r.taken, r.ticketed = r.keyed(r.assetIn), r.keyed(r.assetIn)
	r.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, r.fresh)
	r.task = r.seedTaskFor(r.taken, r.member.String(), "older task")
	tracker := r.uid()
	r.exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, auth_type, status) VALUES ($1::uuid, $2, $1::text, 'ticketing', 'jira', 'token', 'connected')`, tracker, r.tenantA.String())
	r.exec(`INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_key, url, source) VALUES ($1, $2, $3, 'SEC-7', 'https://tracker.example.com/browse/SEC-7', 'platform')`,
		r.tenantA.String(), tracker, r.ticketed)
	r.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, r.assetIn, r.p.id.String())
	// One finding of the group the person cannot see.
	r.key(r.findingOut)
	r.key(r.findingB)
	return r
}

func (r *taskRig) key(finding string) {
	r.exec(`INSERT INTO finding_remediation_keys (finding_id, tenant_id, remediation_key, title, algorithm_version)
		SELECT id, tenant_id, $2, 'Upgrade logging to 2.0', $3 FROM findings WHERE id = $1`,
		finding, taskKey, remediationdom.KeyAlgorithmVersion)
}

func (r *taskRig) keyed(asset string) string {
	id := r.seedFinding(r.tenantA, asset)
	r.key(id)
	return id
}

type groupAnswer struct {
	Data struct {
		Groups []struct {
			Key          string `json:"key"`
			FindingCount int    `json:"finding_count"`
			InTask       int    `json:"in_task"`
			WithTicket   int    `json:"with_ticket"`
			NotConfirmed int    `json:"not_confirmed"`
			Owners       []struct {
				UserID   string `json:"user_id"`
				TeamID   string `json:"team_id"`
				Name     string `json:"name"`
				Findings int    `json:"findings"`
			} `json:"owners"`
			Split []struct {
				UserID     string   `json:"assignee"`
				TeamID     string   `json:"team"`
				Findings   int      `json:"findings"`
				FindingIDs []string `json:"finding_ids"`
			} `json:"suggested_split"`
		} `json:"groups"`
	} `json:"untrusted_data"`
}

func TestMCP_RemediationGroupsSayHowFarTheWorkIs(t *testing.T) {
	r := newTaskRig(t)
	other := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead)
	second := r.seedAsset(r.tenantA)
	r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, r.p.id.String(), r.tenantA.String(), second)
	r.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, second, other.id.String())
	theirs := r.keyed(second)

	list := func(args map[string]any) (groupAnswer, string) {
		out := r.act(r.p, "list_remediation_groups", args)
		var a groupAnswer
		if err := json.Unmarshal([]byte(out), &a); err != nil {
			t.Fatalf("%v: %.900s", err, out)
		}
		return a, out
	}
	got, out := list(map[string]any{})
	if len(got.Data.Groups) != 1 {
		t.Fatalf("groups: %.900s", out)
	}
	g := got.Data.Groups[0]
	if g.FindingCount != 5 || g.InTask != 1 || g.WithTicket != 1 || g.NotConfirmed != 1 {
		t.Errorf("counts: %+v", g)
	}
	if len(g.Owners) != 2 || g.Owners[0].UserID != r.p.id.String() || g.Owners[0].Findings != 4 || g.Owners[1].Findings != 1 {
		t.Errorf("owners: %+v", g.Owners)
	}
	if len(g.Split) != 2 || g.Split[0].Findings != 2 || !slices.Contains(g.Split[0].FindingIDs, r.free) ||
		slices.Contains(g.Split[0].FindingIDs, r.taken) || slices.Contains(g.Split[0].FindingIDs, r.ticketed) ||
		!slices.Equal(g.Split[1].FindingIDs, []string{theirs}) {
		t.Errorf("split: %+v", g.Split)
	}
	for _, hidden := range []string{r.findingOut, r.findingB, "@xo.test"} {
		if strings.Contains(out, hidden) {
			t.Errorf("the answer carries %s", hidden)
		}
	}
	free, out := list(map[string]any{"without_task": true})
	if len(free.Data.Groups) != 1 || free.Data.Groups[0].FindingCount != 4 || free.Data.Groups[0].InTask != 0 {
		t.Errorf("without a task: %.900s", out)
	}
	// Owners are asset data: a key without assets:read gets none.
	bare := r.tool("list_remediation_groups", map[string]any{}, "findings:read")
	if !strings.Contains(bare, "in_task") || strings.Contains(bare, "owners") || strings.Contains(bare, "suggested_split") {
		t.Errorf("without assets:read: %.900s", bare)
	}
}

type savedTasks struct {
	State string `json:"state"`
	Say   string `json:"say"`
	Tasks []struct {
		State    string `json:"state"`
		ID       string `json:"id"`
		URL      string `json:"url"`
		Findings int    `json:"findings"`
		LeftOut  []struct {
			Finding string `json:"finding"`
			Reason  string `json:"reason"`
			Task    string `json:"task"`
			Key     string `json:"key"`
		} `json:"left_out"`
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	} `json:"tasks"`
}

// save calls save_tasks as p, pressing for the person when it asks.
func (r *taskRig) save(p mcpPerson, args map[string]any) (savedTasks, string) {
	r.t.Helper()
	out := r.confirmed(p, "save_tasks", args)
	var s savedTasks
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		r.t.Fatalf("%v: %.900s", err, out)
	}
	return s, out
}

func tasksOf(list ...map[string]any) map[string]any { return map[string]any{"tasks": list} }

func (r *taskRig) taskCount() string {
	return r.one(`SELECT count(*) FROM remediation_tasks WHERE tenant_id = $1`, r.tenantA.String())
}

func (r *taskRig) holds(task string) string {
	return r.one(`SELECT COALESCE(string_agg(finding_id::text, ',' ORDER BY finding_id), '') FROM remediation_task_members
		WHERE task_id = $1 AND role = 'primary' AND left_at IS NULL`, task)
}

func sorted(ids ...string) string {
	slices.Sort(ids)
	return strings.Join(ids, ",")
}

func TestMCP_SaveTasksFromAGroup(t *testing.T) {
	r := newTaskRig(t)
	args := tasksOf(map[string]any{"group": taskKey, "assignee": "me", "due": "2099-01-31"})

	before := r.taskCount()
	preview := r.act(r.p, "save_tasks", map[string]any{"tasks": args["tasks"], "preview": true})
	if !strings.Contains(preview, "NOT DONE") || confirmationID(preview) != "" || r.taskCount() != before {
		t.Fatalf("preview wrote or asked: %.900s", preview)
	}

	got, out := r.save(r.p, args)
	if got.State != "done" || len(got.Tasks) != 1 || got.Tasks[0].State != "done" || got.Tasks[0].Findings != 2 {
		t.Fatalf("%.1500s", out)
	}
	task := got.Tasks[0]
	if r.holds(task.ID) != sorted(r.free, r.fresh) || !strings.Contains(task.URL, task.ID) {
		t.Errorf("task holds %s: %.900s", r.holds(task.ID), out)
	}
	left := map[string]string{}
	for _, l := range task.LeftOut {
		left[l.Finding] = l.Reason + "|" + l.Task + "|" + l.Key
	}
	if len(left) != 2 || left[r.taken] != "in_task|"+r.task+"|" || left[r.ticketed] != "has_ticket||SEC-7" {
		t.Errorf("left out: %v", left)
	}
	if strings.Contains(out, r.findingOut) || strings.Contains(out, r.findingB) {
		t.Errorf("names a finding the person cannot see: %.900s", out)
	}
	code, body := r.call(r.p.web, http.MethodGet, "/api/v1/remediation/tasks/"+task.ID, nil)
	if code != http.StatusOK || !strings.Contains(body, "Upgrade logging to 2.0") || !strings.Contains(body, r.p.id.String()) || !strings.Contains(body, "2099-01-31") {
		t.Errorf("the task page: %d %.900s", code, body)
	}
	// History names the person and the application.
	if n := r.one(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND actor_id = $2 AND resource_id = $3
		AND action = 'remediation_task.created' AND metadata::text LIKE '%xo client%'`, r.tenantA.String(), r.p.id.String(), task.ID); n != "1" {
		t.Errorf("%s audit entries of the creation that name the application", n)
	}
	// Again: everything is in a task already.
	again, out := r.save(r.p, args)
	if again.State != "nothing_changed" && again.State != "refused" {
		t.Errorf("the same call again: %.900s", out)
	}
	if after := r.taskCount(); after != "2" {
		t.Errorf("%s tasks, want 2", after)
	}
}

// A request_id answers the first result again.
func TestMCP_SaveTasksRepeatedRequest(t *testing.T) {
	r := newTaskRig(t)
	args := map[string]any{"request_id": "job-1", "tasks": []map[string]any{{"title": "Fix logging", "finding_ids": []string{r.free}}}}
	first, out := r.save(r.p, args)
	second, again := r.save(r.p, args)
	if first.State != "done" || second.State != "done" || second.Tasks[0].ID != first.Tasks[0].ID {
		t.Fatalf("first %.900s\nagain %.900s", out, again)
	}
	other := map[string]any{"request_id": "job-1", "tasks": []map[string]any{{"title": "Other", "finding_ids": []string{r.fresh}}}}
	if got, out := r.save(r.p, other); got.State != "refused" {
		t.Errorf("the id reused for other arguments: %.900s", out)
	}
}

func TestMCP_SaveTasksStaysInItsLimits(t *testing.T) {
	r := newTaskRig(t)
	create := func(finding string) map[string]any {
		return tasksOf(map[string]any{"title": "x", "finding_ids": []string{finding}})
	}
	before := r.taskCount()

	absent := r.uid()
	missing := r.act(r.p, "save_tasks", create(absent))
	for name, id := range map[string]string{"out of sight": r.findingOut, "another organization": r.findingB} {
		if out := r.act(r.p, "save_tasks", create(id)); strings.ReplaceAll(out, id, absent) != missing || !strings.Contains(out, "not_found") {
			t.Errorf("%s: %.700s\nmissing: %.700s", name, out, missing)
		}
	}
	// Another organization's task answers like one that does not exist.
	change := func(id string) map[string]any {
		return tasksOf(map[string]any{"id": id, "version": 1, "title": "mine now"})
	}
	foreign := r.uid()
	r.exec(`INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin) VALUES ($1::uuid, $2, 'manual:'||$1::text, 'manual', 'b', 'manual')`, foreign, r.tenantB.String())
	r.exec(`INSERT INTO remediation_tasks (id, tenant_id, action_id, title, state) VALUES ($1, $2, $1, 'theirs', 'open')`, foreign, r.tenantB.String())
	if a, b := r.act(r.p, "save_tasks", change(absent)), r.act(r.p, "save_tasks", change(foreign)); strings.ReplaceAll(b, foreign, absent) != a || !strings.Contains(a, "not_found") {
		t.Errorf("another organization's task: %.700s", b)
	}
	viewer := r.person(r.tenantA, r.slugA, "viewer", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	if out := r.act(viewer, "save_tasks", create(r.free)); !strings.Contains(out, "permission_denied") {
		t.Errorf("a viewer: %.700s", out)
	}
	many := make([]map[string]any, 21)
	for i := range many {
		many[i] = map[string]any{"title": "x", "finding_ids": []string{r.free}}
	}
	for name, args := range map[string]map[string]any{
		"21 tasks":                  tasksOf(many...),
		"a field that is not there": tasksOf(map[string]any{"title": "x", "finding_ids": []string{r.free}, "state": "done"}),
		"nothing to hold":           tasksOf(map[string]any{"title": "x"}),
		"both kinds of owner":       tasksOf(map[string]any{"title": "x", "finding_ids": []string{r.free}, "assignee": "me", "team": "a"}),
	} {
		if out := r.act(r.p, "save_tasks", args); !strings.Contains(out, "invalid_argument") || confirmationID(out) != "" {
			t.Errorf("%s: %.700s", name, out)
		}
	}
	if after := r.taskCount(); after != before {
		t.Fatalf("%s tasks, want %s: a refusal wrote", after, before)
	}
}

// Naming somebody who cannot open the findings would let them in, which the
// task page asks the assigner to confirm: the tool does not do it.
func TestMCP_SaveTasksGivesNobodyMoreReach(t *testing.T) {
	r := newTaskRig(t)
	outsider := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead)
	r.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1`, outsider.id.String())
	before := r.taskCount()
	got, out := r.save(r.p, tasksOf(map[string]any{"title": "x", "finding_ids": []string{r.free}, "assignee": outsider.id.String()}))
	if got.State != "refused" || r.taskCount() != before {
		t.Fatalf("%.900s", out)
	}
	if code, _ := r.call(outsider.web, http.MethodGet, "/api/v1/findings/"+r.free, nil); code != http.StatusNotFound {
		t.Errorf("the finding answers %d to the outsider", code)
	}
}

func TestMCP_SaveTasksChanges(t *testing.T) {
	r := newTaskRig(t)
	got, out := r.save(r.p, tasksOf(map[string]any{"title": "Fix logging", "finding_ids": []string{r.free}}))
	if got.State != "done" {
		t.Fatalf("%.900s", out)
	}
	id := got.Tasks[0].ID
	version := func() int {
		var v int
		if err := r.db.QueryRowContext(t.Context(), `SELECT version FROM remediation_tasks WHERE id = $1`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	stale := tasksOf(map[string]any{"id": id, "version": version() + 1, "title": "late"})
	if got, out := r.save(r.p, stale); got.State != "refused" {
		t.Errorf("a version that is not the task's: %.900s", out)
	}
	got, out = r.save(r.p, tasksOf(map[string]any{"id": id, "version": version(), "title": "Upgrade", "assignee": "me",
		"add_finding_ids": []string{r.fresh}, "remove_finding_ids": []string{r.free}}))
	if got.State != "done" || r.holds(id) != r.fresh || r.one(`SELECT title || '|' || assignee_user_id FROM remediation_tasks WHERE id = $1`, id) != "Upgrade|"+r.p.id.String() {
		t.Fatalf("holds %s: %.900s", r.holds(id), out)
	}
	if got, out := r.save(r.p, tasksOf(map[string]any{"id": id, "version": version(), "cancel": true})); got.State != "refused" {
		t.Errorf("canceled without a note: %.900s", out)
	}
	got, out = r.save(r.p, tasksOf(map[string]any{"id": id, "version": version(), "cancel": true, "note": "done elsewhere"}))
	if got.State != "done" || r.one(`SELECT state FROM remediation_tasks WHERE id = $1`, id) != "canceled" {
		t.Errorf("%.900s", out)
	}
}

// Asked first, nothing is written before the press, and two presses made at
// once leave a finding in one task.
func TestMCP_SaveTasksAskedFirst(t *testing.T) {
	r := newTaskRig(t)
	other := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	args := tasksOf(map[string]any{"title": "Fix logging", "finding_ids": []string{r.free}})
	before := r.taskCount()
	people := []mcpPerson{r.p, other}
	ids := make([]string, len(people))
	for i, p := range people {
		r.asking(p)
		ids[i] = confirmationID(r.act(p, "save_tasks", args))
		if ids[i] == "" || r.taskCount() != before {
			t.Fatalf("did not ask first (%q)", ids[i])
		}
	}
	var wg sync.WaitGroup
	for i := range people {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.decide(people[i], ids[i], "approve")
		}()
	}
	wg.Wait()
	if n := r.one(`SELECT count(*) FROM remediation_task_members WHERE finding_id = $1 AND role = 'primary' AND left_at IS NULL`, r.free); n != "1" {
		answers := make([]string, len(people))
		for i, p := range people {
			answers[i] = r.act(p, "save_tasks", withConfirmation(args, ids[i]))
		}
		t.Fatalf("the finding is in %s tasks: %.600s\n%.600s", n, answers[0], answers[1])
	}
}

// An organization that has the user asked before AI changes many at once is
// asked for a call that saves more than one thing.
func TestMCP_SaveTasksManyAtOnceCanBeAsked(t *testing.T) {
	r := newTaskRig(t)
	r.setActs("normal", `{"bulk":"ask"}`)
	one := func(finding string) map[string]any {
		return map[string]any{"title": "x", "finding_ids": []string{finding}}
	}
	before := r.taskCount()
	for name, args := range map[string]map[string]any{
		"two tasks":              tasksOf(one(r.free), one(r.fresh)),
		"a group":                tasksOf(map[string]any{"group": taskKey}),
		"two findings of a task": tasksOf(map[string]any{"title": "x", "finding_ids": []string{r.free, r.fresh}}),
	} {
		if out := r.act(r.p, "save_tasks", args); confirmationID(out) == "" || r.taskCount() != before {
			t.Errorf("%s ran at once: %.700s", name, out)
		}
	}
	if out := r.act(r.p, "save_tasks", tasksOf(one(r.free))); confirmationID(out) != "" || r.taskCount() == before {
		t.Errorf("one finding did not run at once: %.700s", out)
	}
}

// actTally counts the findings of the changes of an application, up to limit.
type actTally struct {
	n, limit int
	q        *redis.MemoryQuota
}

func (c *actTally) Take(ctx context.Context, n int, windows ...redis.QuotaWindow) (redis.QuotaResult, error) {
	for i := range windows {
		windows[i].Limit = c.limit
	}
	res, err := c.q.Take(ctx, n, windows...)
	if res.Taken {
		c.n += n
	}
	return res, err
}

// A task made from a group counts the findings it takes for the day, not one.
func TestMCP_SaveTasksCountsWhatItAdds(t *testing.T) {
	r := newTaskRig(t)
	group := tasksOf(map[string]any{"group": taskKey})
	before := r.taskCount()
	tally := &actTally{limit: 1, q: redis.NewMemoryQuota(time.Now)}
	r.handlers.MCP.SetChangeQuota(tally)
	if got, out := r.save(r.p, group); got.State != "refused" || !strings.Contains(out, "rate_limited") || r.taskCount() != before {
		t.Fatalf("two findings with room for one: %.900s", out)
	}
	tally.n, tally.limit, tally.q = 0, 100, redis.NewMemoryQuota(time.Now)
	if got, out := r.save(r.p, group); got.State != "done" || tally.n != 2 {
		t.Fatalf("counted %d, want 2: %.900s", tally.n, out)
	}
}

// An account whose name is its address is shown without the address; giving
// the whole name still finds it.
func TestMCP_SaveTasksShowsNoAddressAsAName(t *testing.T) {
	r := newTaskRig(t)
	r.exec(`UPDATE users SET name = 'pat@corp.example' WHERE id = $1`, r.p.id.String())
	list := r.act(r.p, "list_remediation_groups", map[string]any{})
	if !strings.Contains(list, `"pat"`) || strings.Contains(list, "@corp.example") {
		t.Errorf("groups: %.900s", list)
	}
	other := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead)
	r.exec(`UPDATE users SET name = 'sam@one.example' WHERE id = $1`, other.id.String())
	second := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead)
	r.exec(`UPDATE users SET name = 'sam@two.example' WHERE id = $1`, second.id.String())
	_, out := r.save(r.p, tasksOf(map[string]any{"title": "x", "finding_ids": []string{r.free}, "assignee": "sam"}))
	if !strings.Contains(out, "candidates") || !strings.Contains(out, other.id.String()) || strings.Contains(out, ".example") {
		t.Errorf("two with one name: %.900s", out)
	}
	// Only the whole name of a member of this organization: a part of it, and
	// the name of somebody who is only in another one, are refused alike.
	outsider := r.person(r.tenantB, r.slugB, "member", mcpoauth.ScopeRead)
	r.exec(`UPDATE users SET name = 'eve@other.example' WHERE id = $1`, outsider.id.String())
	for _, name := range []string{"pat@", "@corp.example", "eve@other.example", "nobody@corp.example"} {
		_, out = r.save(r.p, tasksOf(map[string]any{"title": "x", "finding_ids": []string{r.free}, "assignee": name}))
		if !strings.Contains(out, "no member or team has that name") {
			t.Errorf("assignee %q: %.900s", name, out)
		}
	}
	r.asking(r.p)
	out = r.act(r.p, "save_tasks", tasksOf(map[string]any{"title": "x", "finding_ids": []string{r.free}, "assignee": "pat@corp.example"}))
	id := confirmationID(out)
	if id == "" {
		t.Fatalf("not asked: %.900s", out)
	}
	code, card := r.call(r.p.web, http.MethodGet, "/api/v1/mcp-access/confirmations/"+id, nil)
	if code != http.StatusOK || !strings.Contains(card, `"pat"`) || strings.Contains(card, "pat@corp.example") {
		t.Errorf("the card: %d %.1500s", code, card)
	}
}

// The name of a group can be the title of a leaked secret: a task made from
// it takes the shown name.
func TestMCP_SaveTasksTakesTheShownGroupName(t *testing.T) {
	r := newTaskRig(t)
	const secret = "AKIAIOSFODNN7EXAMPLE"
	r.exec(`UPDATE finding_remediation_keys SET title = $2 WHERE remediation_key = $1`, taskKey, "Secret "+secret+" in config")
	got, out := r.save(r.p, tasksOf(map[string]any{"group": taskKey}))
	if got.State != "done" {
		t.Fatalf("%.900s", out)
	}
	if title := r.one(`SELECT title FROM remediation_tasks WHERE id = $1`, got.Tasks[0].ID); strings.Contains(title, secret) {
		t.Errorf("stored title: %s", title)
	}
}
