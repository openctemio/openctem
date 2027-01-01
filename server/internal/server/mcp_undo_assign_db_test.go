package server

import (
	"net/http"
	"strings"
	"testing"
)

// Undo of who an application said works on a finding (docs/specs/ai-acts.md,
// R34 to R39): the records are those update_findings writes.

// assigned makes one real assignment through the tool and returns its record.
func (r *mcpPermRig) assigned(p mcpPerson, who, finding string) aiRecord {
	r.t.Helper()
	was, team := r.assigneeOf(finding), r.teamsOf(finding)
	out := r.act(p, "update_findings", assignArgs(who, finding))
	if r.assigneeOf(finding) == was && r.teamsOf(finding) == team {
		r.t.Fatalf("assign %s: %.600s", who, out)
	}
	return r.recordOf(finding)
}

// maySee gives a person the asset of a finding, so that they may be assigned it.
func (r *mcpPermRig) maySee(person, finding string) {
	r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
		SELECT $2, tenant_id, asset_id, 'secondary' FROM findings WHERE id = $1`, finding, person)
}

// alsoWith puts a finding in a team, as a rule or a person did before.
func (r *mcpPermRig) alsoWith(finding, team string) {
	r.exec(`INSERT INTO finding_group_assignments (tenant_id, finding_id, group_id) VALUES ($1, $2, $3)`,
		r.tenantA.String(), finding, team)
}

func TestUndo_TakesBackAnAssignment(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	mate := r.person(r.tenantA, r.slugA, "member").id.String()
	team, had := r.team(), r.team()

	taken := r.ownedFinding(p, "new")
	given := r.ownedFinding(p, "confirmed", assetOwner{mate, "primary", false})
	toTeam := r.ownedFinding(p, "new", assetOwner{team, "primary", true})
	r.alsoWith(toTeam, had)
	dropped := r.ownedFinding(p, "new")
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, dropped, mate)
	r.maySee(mate, dropped)

	a, b := r.assigned(p, "me", taken), r.assigned(p, "asset_owner", given)
	c, d := r.assigned(p, "asset_owner", toTeam), r.assigned(p, "none", dropped)
	if r.statusOf(given) != "in_progress" {
		t.Fatalf("work did not start: %s", r.statusOf(given))
	}
	out := r.act(p, "undo_change", map[string]any{"change_ids": []string{a.id, b.id, c.id, d.id}})
	if strings.Count(out, `"result":"undone"`) != 4 {
		t.Fatalf("results: %.900s", out)
	}
	for id, want := range map[string][3]string{
		taken:   {"", "new", ""},
		given:   {"", "confirmed", ""},
		toTeam:  {"", "new", had}, // only the team the change added
		dropped: {mate, "new", ""},
	} {
		if have := [3]string{r.assigneeOf(id), r.statusOf(id), r.teamsOf(id)}; have != want {
			t.Errorf("got %v, want %v", have, want)
		}
	}
	if r.undone(c.id) != p.id.String() {
		t.Errorf("undone by %q", r.undone(c.id))
	}
}

// What somebody reassigned since stays, and the answer says who did it.
func TestUndo_AnAssignmentChangedSinceStays(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	other := r.person(r.tenantA, r.slugA, "member")
	r.exec(`UPDATE users SET name = 'Another Person' WHERE id = $1`, other.id.String())
	team := r.team()
	taken := r.ownedFinding(p, "new")
	toTeam := r.ownedFinding(p, "new", assetOwner{team, "primary", true})
	a, b := r.assigned(p, "me", taken), r.assigned(p, "asset_owner", toTeam)
	r.maySee(other.id.String(), taken)

	if code, body := r.call(other.web, http.MethodPost, "/api/v1/findings/"+taken+"/assign", map[string]any{"user_id": other.id.String()}); code != http.StatusOK {
		t.Fatalf("person assigns: %d %s", code, body)
	}
	r.exec(`DELETE FROM finding_group_assignments WHERE finding_id = $1`, toTeam)

	_, got := r.undo(p.web, a.run, a.id, b.id)
	if got[a.id].Result != "changed" || got[a.id].ChangedBy != "Another Person" || got[a.id].ChangedAt == "" {
		t.Errorf("reassigned: %+v", got[a.id])
	}
	if got[b.id].Result != "changed" || r.undone(a.id) != "" || r.undone(b.id) != "" {
		t.Errorf("team gone: %+v", got[b.id])
	}
	if r.assigneeOf(taken) != other.id.String() || r.teamsOf(toTeam) != "" {
		t.Errorf("assignee %s, teams %s", r.assigneeOf(taken), r.teamsOf(toTeam))
	}
}

// The page where the person confirms an undo says every value that goes back.
func TestUndo_TheConfirmPageShowsEveryValue(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	former := r.person(r.tenantA, r.slugA, "member").id.String()
	r.exec(`UPDATE users SET name = 'Former Holder' WHERE id = $1`, former)
	team := r.team()

	taken := r.ownedFinding(p, "new")
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, taken, former)
	r.maySee(former, taken)
	given := r.ownedFinding(p, "confirmed", assetOwner{former, "primary", false})
	toTeam := r.ownedFinding(p, "new", assetOwner{team, "primary", true})
	tagged := r.newFinding(p)
	a, b, c := r.assigned(p, "me", taken), r.assigned(p, "asset_owner", given), r.assigned(p, "asset_owner", toTeam)
	r.aiConfirms(p, tagged)
	r.exec(`UPDATE mcp_ai_changes SET tags_added = '{ai-tag}', tags_removed = '{was-there}' WHERE finding_id = $1`, tagged)
	r.exec(`UPDATE findings SET tags = '{ai-tag}' WHERE id = $1`, tagged)
	d := r.recordOf(tagged)

	r.asking(p)
	for name, k := range map[string]struct {
		change string
		shows  []string
	}{
		"assignee": {a.id, []string{`"assignee"`, "Former Holder"}},
		"and work": {b.id, []string{`"assignee"`, "Former Holder", `"status"`, `"confirmed"`}},
		"team":     {c.id, []string{`"group"`, "team-" + team}},
		"tags":     {d.id, []string{`"tags_added"`, "was-there", `"tags_removed"`, "ai-tag", `"status"`}},
	} {
		asked := confirmationID(r.act(p, "undo_change", map[string]any{"change_ids": []string{k.change}}))
		if asked == "" {
			t.Fatalf("%s: it did not ask", name)
		}
		_, page := r.call(p.web, http.MethodGet, "/api/v1/mcp-access/confirmations/"+asked, nil)
		for _, s := range k.shows {
			if !strings.Contains(page, s) {
				t.Errorf("%s: the page does not show %s: %.900s", name, s, page)
			}
		}
	}
	out := r.confirmed(p, "undo_change", map[string]any{"change_ids": []string{c.id}})
	if r.teamsOf(toTeam) != "" {
		t.Errorf("after the press: teams %s: %.600s", r.teamsOf(toTeam), out)
	}
}

// Putting an assignee back needs the right to assign, and no more: whoever may
// assign and not change a status can take back what they had assigned.
func TestUndo_AnAssignmentNeedsTheRightToAssign(t *testing.T) {
	r := newMCPRequestRig(t)
	for name, k := range map[string]struct {
		perm, want string
		tool       bool
	}{
		"assign, on the page":        {"findings:assign", "undone", false},
		"assign, through the tool":   {"findings:assign", "undone", true},
		"status only, on the page":   {"findings:status", "not_allowed", false},
		"status only, in the tool":   {"findings:status", "not_allowed", true},
		"fix claims only, no assign": {"findings:fix_apply", "not_allowed", false},
	} {
		t.Run(name, func(t *testing.T) {
			p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
			team := r.team()
			mine := r.ownedFinding(p, "new")
			toTeam := r.ownedFinding(p, "new", assetOwner{team, "primary", true})
			a, b := r.assigned(p, "me", mine), r.assigned(p, "asset_owner", toTeam)
			r.onlyPerms(p, "assets:read", "findings:read", k.perm)
			if k.tool {
				out := r.act(p, "undo_change", map[string]any{"change_ids": []string{a.id, b.id}})
				if strings.Count(out, `"result":"`+k.want+`"`) != 2 {
					t.Errorf("results: %.700s", out)
				}
			} else if code, got := r.undo(p.web, a.run, a.id, b.id); got[a.id].Result != k.want || got[b.id].Result != k.want {
				t.Errorf("results: %d %+v", code, got)
			}
			if back := r.assigneeOf(mine) == "" && r.teamsOf(toTeam) == ""; back != (k.want == "undone") {
				t.Errorf("assignee %q, teams %q", r.assigneeOf(mine), r.teamsOf(toTeam))
			}
		})
	}
}

// An undo counts as the kinds of work of what it puts back.
func TestUndo_FollowsTheKindsOfWhatItPutsBack(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	for _, c := range []struct {
		groups          string
		assigns, status bool
	}{
		{`{"status":"never"}`, true, false},
		{`{"assign":"never"}`, false, true},
	} {
		r.setActs("normal", `{}`)
		mine, moved := r.ownedFinding(p, "new"), r.newFinding(p)
		a := r.assigned(p, "me", mine)
		r.aiConfirms(p, moved)
		b := r.recordOf(moved)
		r.setActs("normal", c.groups)
		for id, k := range map[string]struct {
			finding string
			runs    bool
		}{a.id: {mine, c.assigns}, b.id: {moved, c.status}} {
			out := r.act(p, "undo_change", map[string]any{"change_ids": []string{id}})
			if ran := r.undone(id) != ""; ran != k.runs || !ran && !strings.Contains(out, "ai_act_off") {
				t.Errorf("%s: %s undone %v, want %v: %.500s", c.groups, k.finding, ran, k.runs, out)
			}
		}
	}
}

// An account may be named by its address: undo names the person without it,
// in the answer and in the history.
func TestUndo_ANameThatIsAnAddressIsNotShown(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	mate, other := r.person(r.tenantA, r.slugA, "member").id.String(), r.person(r.tenantA, r.slugA, "member")
	r.exec(`UPDATE users SET name = 'mate.person@example.com' WHERE id = $1`, mate)
	r.exec(`UPDATE users SET name = 'other.person@example.com' WHERE id = $1`, other.id.String())
	taken := r.ownedFinding(p, "new")
	dropped := r.ownedFinding(p, "new")
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, dropped, mate)
	r.maySee(mate, dropped)
	a, b := r.assigned(p, "me", taken), r.assigned(p, "none", dropped)
	r.maySee(other.id.String(), taken)
	if code, body := r.call(other.web, http.MethodPost, "/api/v1/findings/"+taken+"/assign", map[string]any{"user_id": other.id.String()}); code != http.StatusOK {
		t.Fatalf("person assigns: %d %s", code, body)
	}

	_, got := r.undo(p.web, a.run, a.id, b.id)
	if got[a.id].ChangedBy != "other.person" {
		t.Errorf("changed by %q", got[a.id].ChangedBy)
	}
	if name := r.one(`SELECT changes->>'assignee_name' FROM finding_activities
		WHERE finding_id = $1 AND activity_type = 'assigned' ORDER BY created_at DESC LIMIT 1`, dropped); name != "mate.person" {
		t.Errorf("the history names %q", name)
	}
}
