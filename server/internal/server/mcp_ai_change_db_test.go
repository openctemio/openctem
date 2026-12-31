package server

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// A change an application makes at once is recorded with what puts it back
// (docs/specs/ai-acts.md, "The record of a change").

func (r *mcpPermRig) aiChanges(p mcpPerson) string {
	return r.one(`SELECT count(*)::text FROM mcp_ai_changes c JOIN mcp_oauth_grants g ON g.id = c.grant_id
		WHERE c.tenant_id = $1 AND g.user_id = $2`, r.tenantA.String(), p.id.String())
}

func (r *mcpPermRig) grantOf(p mcpPerson) string {
	return r.one(`SELECT id::text FROM mcp_oauth_grants WHERE user_id = $1`, p.id.String())
}

func (r *mcpPermRig) newFinding(p mcpPerson) string {
	id := r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET status = 'new', assigned_to = $2 WHERE id = $1`, id, p.id.String())
	return id
}

// The record and the change are one transaction: no record, no change.
func TestAIChange_IsRecordedInTheSameTransaction(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	confirm := r.newFinding(p)
	fix := r.inProgress(r.assetIn, p.id.String())
	name := "ai_change_refused_" + strings.ReplaceAll(confirm, "-", "")
	// The application's database role may not change the schema.
	owner, err := sql.Open("postgres", testdb.AdminURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	if _, err := owner.ExecContext(context.Background(), `ALTER TABLE mcp_ai_changes ADD CONSTRAINT `+name+
		` CHECK (finding_id NOT IN ('`+confirm+`', '`+fix+`'))`); err != nil {
		t.Fatal(err)
	}
	drop := func() {
		_, _ = owner.ExecContext(context.Background(), `ALTER TABLE mcp_ai_changes DROP CONSTRAINT IF EXISTS `+name)
	}
	t.Cleanup(drop)

	calls := []struct {
		tool, id, status string
		args             map[string]any
	}{
		{"update_findings", confirm, "new", map[string]any{"finding_ids": []string{confirm}, "status": "confirmed",
			"reason": "seen by bob@example.com with AKIAIOSFODNN7EXAMPLE"}},
		{"report_fix", fix, "in_progress", map[string]any{"finding_ids": []string{fix}, "note": "patched"}},
	}
	for _, c := range calls {
		out := r.act(p, c.tool, c.args)
		moves := r.one(`SELECT count(*)::text FROM finding_activities WHERE finding_id = $1 AND changes->>'new_status' IS NOT NULL`, c.id)
		if r.statusOf(c.id) != c.status || moves != "0" || r.aiChanges(p) != "0" {
			t.Errorf("%s without its record: %s, %s moves in the history: %.600s", c.tool, r.statusOf(c.id), moves, out)
		}
	}
	if t.Failed() {
		return
	}

	drop()
	for _, c := range calls {
		r.act(p, c.tool, c.args)
	}
	row := `SELECT concat_ws('|', tenant_id, user_id, grant_id, client_name <> '', old_status, new_status,
		old_assignee_id = new_assignee_id, finding_id) FROM mcp_ai_changes WHERE finding_id = $1`
	for id, move := range map[string]string{confirm: "new|confirmed", fix: "in_progress|fix_applied"} {
		want := strings.Join([]string{r.tenantA.String(), p.id.String(), r.grantOf(p), "t", move, "t", id}, "|")
		if got := r.one(row, id); got != want {
			t.Errorf("record %s, want %s", got, want)
		}
	}
	// The reason is masked as the text of a finding is.
	reason := r.one(`SELECT reason FROM mcp_ai_changes WHERE finding_id = $1`, confirm)
	if !strings.HasPrefix(reason, "seen by ") || strings.Contains(reason, "bob@example.com") || strings.Contains(reason, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("reason stored: %q", reason)
	}
	if got := r.one(`SELECT reason FROM mcp_ai_changes WHERE finding_id = $1`, fix); got != "patched" {
		t.Errorf("note stored: %q", got)
	}
}

// What a person confirmed on the page is their own change, and a call that
// changes no field of a finding leaves nothing to put back.
func TestAIChange_OnlyChangesMadeAtOnceAreRecorded(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	id := r.newFinding(p)
	r.act(p, "add_finding_comment", map[string]any{"finding_id": id, "content": "seen"})
	r.act(p, "propose_finding_status", map[string]any{"finding_id": id, "status": "false_positive", "closure_reason": "detection_error", "justification": "x"})
	if r.statusOf(id) != "new" || r.aiChanges(p) != "0" {
		t.Fatalf("comment and request: %s, %s records", r.statusOf(id), r.aiChanges(p))
	}
	r.asking(p)
	args := map[string]any{"finding_ids": []string{id}, "status": "confirmed"}
	out := r.confirmed(p, "update_findings", args)
	moves := r.one(`SELECT count(*)::text FROM finding_activities WHERE finding_id = $1 AND changes->>'new_status' IS NOT NULL`, id)
	if r.statusOf(id) != "confirmed" || moves != "1" || r.aiChanges(p) != "0" {
		t.Errorf("confirmed by the person: %s, %s moves, %s records: %.400s", r.statusOf(id), moves, r.aiChanges(p), out)
	}
}

// Arguments that cannot be read are the caller's to correct: the call is
// refused as written, and nothing runs.
func TestAIChange_UnreadableArgumentIsInvalid(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	id := r.newFinding(p)
	fix := r.inProgress(r.assetIn, p.id.String())
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"update_findings", map[string]any{"finding_ids": id, "status": "confirmed"}},
		{"update_findings", map[string]any{"finding_ids": []string{id}, "status": "confirmed", "reason": 7}},
		{"report_fix", map[string]any{"finding_ids": []string{fix}, "note": []string{"patched"}}},
	} {
		if out := r.act(p, c.tool, c.args); !strings.Contains(out, "invalid_argument") {
			t.Errorf("%s: %.400s", c.tool, out)
		}
	}
	if r.statusOf(id) != "new" || r.statusOf(fix) != "in_progress" || r.aiChanges(p) != "0" {
		t.Errorf("%s, %s, %s records", r.statusOf(id), r.statusOf(fix), r.aiChanges(p))
	}
}

// A list leaves one record for each finding it changed, each with its own
// reason, all of one call and one run.
func TestAIChange_ListIsRecordedFindingByFinding(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	a, b, c := r.newFinding(p), r.newFinding(p), r.newFinding(p)
	out := r.act(p, "update_findings", map[string]any{"changes": []map[string]any{
		{"finding_id": a, "status": "confirmed", "reason": "first, told by bob@example.com"},
		{"finding_id": b, "status": "confirmed", "reason": "second"},
		{"finding_id": c, "status": "confirmed"}}})
	got := r.one(`SELECT concat_ws('|', count(*), count(DISTINCT finding_id), count(DISTINCT call_id), count(DISTINCT run_id),
		bool_or(reason LIKE '%bob@example.com%')) FROM mcp_ai_changes WHERE finding_id IN ($1, $2, $3)`, a, b, c)
	if got != "3|3|1|1|f" {
		t.Fatalf("records %s: %.900s", got, out)
	}
	for id, why := range map[string]string{b: "second", c: ""} {
		if have := r.one(`SELECT coalesce(reason, '') FROM mcp_ai_changes WHERE finding_id = $1`, id); have != why {
			t.Errorf("reason %q, want %q", have, why)
		}
	}
}

// A finding a list did not reach in time has no record. The first change waits
// for a row another transaction holds until the list's 20 seconds are over.
func TestAIChange_NotReachedIsNotRecorded(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	a, b := r.newFinding(p), r.newFinding(p)
	owner, err := sql.Open("postgres", testdb.AdminURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	tx, err := owner.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.ExecContext(context.Background(), `SELECT 1 FROM findings WHERE id = $1 FOR UPDATE`, a); err != nil {
		t.Fatal(err)
	}
	release := time.AfterFunc(21*time.Second, func() { _ = tx.Rollback() })
	t.Cleanup(func() { release.Stop() })
	out := r.act(p, "update_findings", map[string]any{"changes": []map[string]any{
		{"finding_id": a, "status": "confirmed"}, {"finding_id": b, "status": "confirmed"}}})
	if !strings.Contains(out, "not_reached") || r.statusOf(a) != "confirmed" || r.statusOf(b) != "new" {
		t.Fatalf("%s, %s: %.900s", r.statusOf(a), r.statusOf(b), out)
	}
	if got := r.one(`SELECT concat_ws('|', count(*), count(*) FILTER (WHERE finding_id = $1)) FROM mcp_ai_changes
		WHERE finding_id IN ($1, $2)`, a, b); got != "1|1" {
		t.Errorf("records %s, want one, of the finding that changed", got)
	}
}

// The record stays when the finding or the person is deleted.
func TestAIChange_SurvivesPersonAndFindingDeleted(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	id := r.newFinding(p)
	r.act(p, "update_findings", map[string]any{"finding_ids": []string{id}, "status": "confirmed"})
	row := r.one(`SELECT id::text FROM mcp_ai_changes WHERE finding_id = $1`, id)
	r.exec(`DELETE FROM findings WHERE id = $1 AND tenant_id = $2`, id, r.tenantA.String())
	r.exec(`DELETE FROM users WHERE id = $1`, p.id.String())
	got := r.one(`SELECT concat_ws('|', tenant_id, coalesce(finding_id::text, 'no finding'), coalesce(user_id::text, 'no person'),
		coalesce(old_assignee_id::text, 'no assignee'), old_status, new_status) FROM mcp_ai_changes WHERE id = $1`, row)
	if want := r.tenantA.String() + "|no finding|no person|no assignee|new|confirmed"; got != want {
		t.Errorf("record %s, want %s", got, want)
	}
}

// The same call sent again, at once or later, changes once and is recorded once.
func TestAIChange_SameCallTwiceIsOneRow(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	id := r.inProgress(r.assetIn, p.id.String())
	args := map[string]any{"finding_ids": []string{id}, "note": "patched"}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.appCall(p, "report_fix", args)
		}()
	}
	wg.Wait()
	r.act(p, "report_fix", args)
	if r.statusOf(id) != "fix_applied" || r.aiChanges(p) != "1" {
		t.Errorf("%s, %s records", r.statusOf(id), r.aiChanges(p))
	}
}

// A run is the changes of one connection less than 30 minutes apart.
func TestAIRun_GapOf30MinutesStartsANewRun(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	q := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	change := func(who mcpPerson) (run string) {
		t.Helper()
		id := r.newFinding(who)
		r.act(who, "update_findings", map[string]any{"finding_ids": []string{id}, "status": "confirmed"})
		return r.one(`SELECT run_id::text FROM mcp_ai_changes WHERE finding_id = $1`, id)
	}
	age := func(by string) {
		r.exec(`UPDATE mcp_ai_changes SET created_at = created_at - $2::interval WHERE grant_id = $1`, r.grantOf(p), by)
	}
	first := change(p)
	age("29 minutes")
	second := change(p)
	other := change(q)
	age("31 minutes")
	third := change(p)
	if second != first || third == first || other == first || other == third {
		t.Errorf("runs: %s, after 29 minutes %s, another connection %s, after 31 minutes %s", first, second, other, third)
	}
}
