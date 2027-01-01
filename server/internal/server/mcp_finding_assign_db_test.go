package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Giving a finding to somebody through an application (docs/specs/ai-acts.md,
// R8f to R8i).

// ownedFinding is an open finding nobody has, on an asset of its own that p
// may see and that has the given owners.
func (r *mcpPermRig) ownedFinding(p mcpPerson, status string, owners ...assetOwner) string {
	r.t.Helper()
	asset := r.seedAsset(r.tenantA)
	for i, o := range owners {
		var user, team any
		if o.team {
			team = o.id
		} else {
			user = o.id
		}
		r.exec(`INSERT INTO asset_owners (asset_id, user_id, group_id, ownership_type, assigned_at)
			VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))`, asset, user, team, o.level, i)
	}
	r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')
		ON CONFLICT DO NOTHING`, p.id.String(), r.tenantA.String(), asset)
	id := r.seedFinding(r.tenantA, asset)
	r.exec(`UPDATE findings SET status = $2, assigned_to = NULL WHERE id = $1`, id, status)
	return id
}

type assetOwner struct {
	id, level string
	team      bool
}

func (r *mcpPermRig) assigneeOf(finding string) string {
	return r.one(`SELECT COALESCE(assigned_to::text, '') FROM findings WHERE id = $1`, finding)
}

func (r *mcpPermRig) teamsOf(finding string) string {
	return r.one(`SELECT COALESCE(string_agg(group_id::text, ',' ORDER BY group_id), '') FROM finding_group_assignments WHERE finding_id = $1`, finding)
}

func (r *mcpPermRig) team() string {
	id := shared.NewID().String()
	r.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, $3, $3)`, id, r.tenantA.String(), "team-"+id)
	return id
}

func assignArgs(who string, findings ...string) map[string]any {
	changes := make([]map[string]any, len(findings))
	for i, id := range findings {
		changes[i] = map[string]any{"finding_id": id, "assignee": who}
	}
	return map[string]any{"changes": changes}
}

type assignAnswer struct {
	State   string `json:"state"`
	Changed []struct {
		FindingID   string `json:"finding_id"`
		Assigned    string `json:"assigned"`
		WorkStarted bool   `json:"work_started"`
	} `json:"changed"`
	Unchanged []struct {
		FindingID string `json:"finding_id"`
		Why       string `json:"why"`
		Message   string `json:"message"`
	} `json:"unchanged"`
}

// outcomes is, for each finding of the answer, what became of it.
func (r *mcpPermRig) outcomes(p mcpPerson, args map[string]any) (map[string]string, string) {
	r.t.Helper()
	text := r.answer(p, "update_findings", args)
	var a assignAnswer
	_ = json.Unmarshal([]byte(text), &a)
	out := map[string]string{}
	for _, c := range a.Changed {
		out[c.FindingID] = c.Assigned
		if c.WorkStarted {
			out[c.FindingID] += ", work started"
		}
	}
	for _, c := range a.Unchanged {
		out[c.FindingID] = c.Why
	}
	return out, text
}

// Taking a finding and giving it back is what the finding's page does, for
// the same person.
func TestMCP_AssignEqualsTheConsole(t *testing.T) {
	r := newMCPRequestRig(t)
	other := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	for _, role := range []string{"member", "fixer", "viewer"} {
		for _, asks := range []bool{false, true} {
			for _, c := range []struct{ who, path string }{{"me", "assign"}, {"none", "unassign"}} {
				name := role + " " + c.who
				if asks {
					name += " asking first"
				}
				t.Run(name, func(t *testing.T) {
					p := r.person(r.tenantA, r.slugA, role, writeScopes...)
					web, app := r.ownedFinding(p, "new"), r.ownedFinding(p, "new")
					for _, id := range []string{web, app} {
						r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, id, other.id.String())
					}
					code, body := r.call(p.web, http.MethodPost, "/api/v1/findings/"+web+"/"+c.path, map[string]any{"user_id": p.id.String()})
					var out string
					if asks && role == "member" {
						r.asking(p)
						out = r.confirmed(p, "update_findings", assignArgs(c.who, app))
					} else {
						out = r.act(p, "update_findings", assignArgs(c.who, app))
					}
					if got, want := r.assigneeOf(app), r.assigneeOf(web); got != want {
						t.Fatalf("through the application %q, in the console %q (%d %.300s): %.600s", got, want, code, body, out)
					}
					if moved := r.assigneeOf(app) != other.id.String(); moved != (role == "member") {
						t.Fatalf("a %s changed the assignee: %v (%d %.300s)", role, moved, code, body)
					}
					if r.statusOf(app) != "new" {
						t.Errorf("status %s", r.statusOf(app))
					}
				})
			}
		}
	}
}

// Another organization's finding and one out of sight answer like one that
// does not exist, and stay as they are.
func TestMCP_AssignStaysInItsLimits(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	for _, who := range []string{"me", "none", "asset_owner"} {
		absent := r.uid()
		missing := r.act(p, "update_findings", assignArgs(who, absent))
		if !strings.Contains(missing, "not_found") {
			t.Errorf("%s, a finding that does not exist: %.400s", who, missing)
		}
		for name, id := range map[string]string{"out of sight": r.findingOut, "another organization": r.findingB} {
			was := r.assigneeOf(id)
			if out := r.act(p, "update_findings", assignArgs(who, id)); strings.ReplaceAll(out, id, absent) != missing || r.assigneeOf(id) != was {
				t.Errorf("%s, %s: %.500s", who, name, out)
			}
		}
	}
	// A person is not named, in any way.
	id := r.ownedFinding(p, "new")
	for _, who := range []string{p.id.String(), p.id.String() + "@xo.test", "p", ""} {
		if out := r.act(p, "update_findings", assignArgs(who, id)); !strings.Contains(out, "invalid_argument") || r.assigneeOf(id) != "" {
			t.Errorf("assignee %q: %.400s", who, out)
		}
	}
	if out := r.act(p, "update_findings", map[string]any{"changes": []map[string]any{{"finding_id": id}}}); !strings.Contains(out, "invalid_argument") {
		t.Errorf("neither a status nor an assignee: %.400s", out)
	}
}

// A role lowered behind the cache holds from the next call.
func TestMCP_AssignReadsTheRightOfNow(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	first, second := r.ownedFinding(p, "new"), r.ownedFinding(p, "new")
	if out := r.act(p, "update_findings", assignArgs("me", first)); r.assigneeOf(first) != p.id.String() {
		t.Fatalf("a member may do this: %.500s", out)
	}
	r.lowerBehindTheCache(p, func() { r.viewerInTheDatabase(p) })
	if out := r.act(p, "update_findings", assignArgs("me", second)); r.assigneeOf(second) != "" || !strings.Contains(out, "permission_denied") {
		t.Errorf("after the role was lowered: %.500s", out)
	}
}

// The owner is the one the console picks; where the level it picks has more
// than one, nobody is chosen.
func TestMCP_AssignToTheOwnerOfTheAsset(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	person := func(role string) string { return r.person(r.tenantA, r.slugA, role).id.String() }
	a, b, c, gone := person("member"), person("member"), person("member"), person("member")
	r.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, gone)
	team, team2 := r.team(), r.team()
	for name, k := range map[string]struct {
		owners   []assetOwner
		assignee string
		team     string
		want     string
	}{
		"primary before secondary":      {[]assetOwner{{b, "secondary", false}, {a, "primary", false}}, a, "", "owner"},
		"one primary, two secondary":    {[]assetOwner{{a, "primary", false}, {b, "secondary", false}, {c, "secondary", false}}, a, "", "owner"},
		"two primary":                   {[]assetOwner{{a, "primary", false}, {b, "primary", false}}, "", "", "many_owners"},
		"two secondary, no primary":     {[]assetOwner{{a, "secondary", false}, {b, "secondary", false}}, "", "", "many_owners"},
		"a person before a team":        {[]assetOwner{{team, "primary", true}, {a, "secondary", false}}, a, "", "owner"},
		"a team":                        {[]assetOwner{{team, "primary", true}}, "", team, "team"},
		"two teams":                     {[]assetOwner{{team, "primary", true}, {team2, "primary", true}}, "", "", "many_owners"},
		"no owner":                      {nil, "", "", "no_owner"},
		"the owner left":                {[]assetOwner{{gone, "primary", false}}, "", "", "no_owner"},
		"two primary, one of them left": {[]assetOwner{{gone, "primary", false}, {a, "primary", false}}, a, "", "owner"},
	} {
		t.Run(name, func(t *testing.T) {
			id := r.ownedFinding(p, "new", k.owners...)
			got, text := r.outcomes(p, assignArgs("asset_owner", id, r.ownedFinding(p, "new", assetOwner{p.id.String(), "primary", false})))
			if got[id] != k.want || r.assigneeOf(id) != k.assignee || r.teamsOf(id) != k.team {
				t.Errorf("%q, assignee %q, teams %q: %.700s", got[id], r.assigneeOf(id), r.teamsOf(id), text)
			}
			for _, who := range []string{a, b, c, gone, team, team2, "@xo.test"} {
				if strings.Contains(text, who) {
					t.Errorf("the answer names %s: %.700s", who, text)
				}
			}
		})
	}
}

// Work starts on a confirmed finding only, as in the console; a finding that
// somebody has, or a closed one, stays.
func TestMCP_AssignStartsWorkAsTheConsole(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	owner, other := r.person(r.tenantA, r.slugA, "member"), r.person(r.tenantA, r.slugA, "member")
	of := assetOwner{owner.id.String(), "primary", false}
	fresh, confirmed, closed := r.ownedFinding(p, "new", of), r.ownedFinding(p, "confirmed", of), r.ownedFinding(p, "resolved", of)
	mine, theirs := r.ownedFinding(p, "confirmed", of), r.ownedFinding(p, "confirmed", of)
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, mine, p.id.String())
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, theirs, other.id.String())
	r.services.Vulnerability.EnableTicketStatusSync()
	r.exec(`UPDATE findings SET work_item_uris = ARRAY['https://tracker.example.com/browse/X-1'] WHERE id = ANY($1::uuid[])`, "{"+fresh+","+confirmed+","+theirs+"}")
	got, text := r.outcomes(p, assignArgs("asset_owner", fresh, confirmed, closed, mine, theirs))
	// Two findings, one of them started: the owner hears once.
	if have := r.one(`SELECT COALESCE(string_agg(notification_type || ' ' || COALESCE(message_params->>'count', '?'), ', '), '') FROM notifications WHERE audience_id = $1`, of.id); have != "finding_assigned 2" {
		t.Errorf("the owner was told %q, want one notice about 2 findings", have)
	}
	// Only the start tells the linked ticket.
	for id, want := range map[string]string{fresh: "0", confirmed: "1", theirs: "0"} {
		if have := r.ticketJobs(id); have != want {
			t.Errorf("%s: %s ticket pushes, want %s", got[id], have, want)
		}
	}
	for id, want := range map[string][3]string{
		fresh:     {"owner", "new", of.id},
		confirmed: {"owner, work started", "in_progress", of.id},
		closed:    {"closed", "resolved", ""},
		mine:      {"already_assigned", "confirmed", p.id.String()},
		theirs:    {"already_assigned", "confirmed", other.id.String()},
	} {
		if have := [3]string{got[id], r.statusOf(id), r.assigneeOf(id)}; have != want {
			t.Errorf("got %v, want %v", have, want)
		}
	}
	if strings.Contains(text, of.id) || strings.Contains(text, other.id.String()) || !strings.Contains(text, "to someone") || !strings.Contains(text, "to the user") {
		t.Errorf("who has the findings: %.900s", text)
	}
	const entry = `SELECT concat_ws('|', actor_id, via_id IS NOT NULL) FROM finding_activities WHERE finding_id = $1 AND changes->>'new_status' = 'in_progress'`
	if have := r.one(entry, confirmed); have != p.id.String()+"|t" {
		t.Errorf("history %s", have)
	}
}

// One entry with a status and an assignee is one change and one record; when
// one of the two cannot be done, neither is.
func TestMCP_StatusAndAssigneeAreOneChange(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	owner, team := r.person(r.tenantA, r.slugA, "member").id.String(), r.team()
	both := func(id string) map[string]any {
		return map[string]any{"changes": []map[string]any{{"finding_id": id, "status": "confirmed", "assignee": "asset_owner", "reason": "seen"}}}
	}
	owned, orphan := r.ownedFinding(p, "new", assetOwner{owner, "primary", false}), r.ownedFinding(p, "new")
	toTeam := r.ownedFinding(p, "new", assetOwner{team, "primary", true})

	out := r.act(p, "update_findings", both(owned))
	const record = `SELECT concat_ws('|', count(*), min(old_status), min(new_status), COALESCE(min(old_assignee_id::text), 'nobody'), min(new_assignee_id::text), min(reason))
		FROM mcp_ai_changes WHERE finding_id = $1`
	if got, want := r.one(record, owned), "1|new|in_progress|nobody|"+owner+"|seen"; got != want || r.statusOf(owned) != "in_progress" {
		t.Errorf("record %s, want %s: %.600s", got, want, out)
	}
	if out := r.act(p, "update_findings", both(orphan)); r.statusOf(orphan) != "new" || !strings.Contains(out, "no owner") || r.one(`SELECT count(*)::text FROM mcp_ai_changes WHERE finding_id = $1`, orphan) != "0" {
		t.Errorf("without an owner: %s: %.600s", r.statusOf(orphan), out)
	}
	// Giving a finding to a team changes no field of it, and is recorded too.
	out = r.act(p, "update_findings", assignArgs("asset_owner", toTeam))
	if n := r.one(`SELECT count(*)::text FROM mcp_ai_changes c WHERE finding_id = $1 AND to_jsonb(c)->>'team_added_id' = $2`, toTeam, team); n != "1" || r.teamsOf(toTeam) != team {
		t.Errorf("to a team: %s records, teams %s: %.600s", n, r.teamsOf(toTeam), out)
	}
}

// Assigning follows the kind "assign"; one that can start work follows the
// kind "status" as well.
func TestMCP_AssignIsItsOwnKindOfWork(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	of := assetOwner{p.id.String(), "primary", false}
	for _, c := range []struct {
		groups, who string
		runs        bool
	}{
		{`{"status":"never"}`, "me", true},
		{`{"status":"never"}`, "asset_owner", false},
		{`{"assign":"never"}`, "me", false},
		{`{"assign":"never"}`, "asset_owner", false},
	} {
		r.setActs("normal", c.groups)
		id := r.ownedFinding(p, "confirmed", of)
		out := r.act(p, "update_findings", assignArgs(c.who, id))
		if ran := r.assigneeOf(id) != ""; ran != c.runs || !ran && !strings.Contains(out, "ai_act_off") {
			t.Errorf("%s with %s: ran %v: %.500s", c.who, c.groups, ran, out)
		}
	}
	// A status alone is not stopped by a choice about assigning.
	r.setActs("normal", `{"assign":"never"}`)
	id := r.ownedFinding(p, "new")
	if out := r.act(p, "update_findings", map[string]any{"changes": []map[string]any{{"finding_id": id, "status": "confirmed"}}}); r.statusOf(id) != "confirmed" {
		t.Errorf("a status alone: %.500s", out)
	}
}

// The page names who gets the finding. When that is another person at the
// press, nothing is done.
func TestMCP_AssignIsConfirmedOnlyAsShown(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	first, next := r.person(r.tenantA, r.slugA, "member").id.String(), r.person(r.tenantA, r.slugA, "member").id.String()
	r.exec(`UPDATE users SET name = 'An Example' WHERE id = $1`, first)
	r.asking(p)
	id := r.ownedFinding(p, "confirmed", assetOwner{first, "primary", false})
	asked := confirmationID(r.act(p, "update_findings", assignArgs("asset_owner", id)))
	if asked == "" || r.assigneeOf(id) != "" {
		t.Fatal("it did not ask, or did not wait")
	}
	if _, page := r.call(p.web, http.MethodGet, "/api/v1/mcp-access/confirmations/"+asked, nil); !strings.Contains(page, "An Example") || !strings.Contains(page, "in_progress") {
		t.Errorf("the page does not say who gets it, or that work starts: %.900s", page)
	}
	r.exec(`UPDATE asset_owners SET user_id = $2 WHERE user_id = $1`, first, next)
	if code, body := r.decide(p, asked, "approve"); code != http.StatusConflict || r.assigneeOf(id) != "" || r.statusOf(id) != "confirmed" {
		t.Errorf("pressed after the owner changed: %d %.500s", code, body)
	}
}
