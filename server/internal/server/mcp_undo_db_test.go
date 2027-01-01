package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Undo of the changes an application made at once
// (docs/specs/ai-acts.md, "Undo").

type undoResult struct {
	ChangeID  string `json:"change_id"`
	Result    string `json:"result"`
	FindingID string `json:"finding_id"`
	Status    string `json:"finding_status"`
	ChangedBy string `json:"changed_by"`
	ChangedAt string `json:"changed_at"`
	Surviving string `json:"surviving_finding_id"`
}

type aiRecord struct{ id, run string }

func (r *mcpPermRig) recordOf(finding string) aiRecord {
	id, run, _ := strings.Cut(r.one(`SELECT id::text || '|' || run_id::text FROM mcp_ai_changes
		WHERE finding_id = $1 ORDER BY created_at DESC LIMIT 1`, finding), "|")
	return aiRecord{id, run}
}

func (r *mcpPermRig) aiConfirms(p mcpPerson, findings ...string) {
	r.t.Helper()
	for _, f := range findings {
		out := r.act(p, "update_findings", map[string]any{"finding_ids": []string{f}, "status": "confirmed"})
		if r.statusOf(f) != "confirmed" {
			r.t.Fatalf("confirm: %.600s", out)
		}
	}
}

func undoPath(run string) string { return "/api/v1/ai-work/runs/" + run + "/undo" }

// undo asks the API to take the changes back and returns the result of each,
// by change id.
func (r *mcpPermRig) undo(token, run string, changes ...string) (int, map[string]undoResult) {
	r.t.Helper()
	code, body := r.call(token, http.MethodPost, undoPath(run), map[string]any{"change_ids": changes})
	var answer struct {
		Results []undoResult `json:"results"`
	}
	_ = json.Unmarshal([]byte(body), &answer)
	out := map[string]undoResult{}
	for _, res := range answer.Results {
		out[res.ChangeID] = res
	}
	if code == http.StatusOK && len(out) == 0 {
		r.t.Fatalf("no results: %.600s", body)
	}
	return code, out
}

func (r *mcpPermRig) undone(change string) string {
	return r.one(`SELECT COALESCE(undone_by::text, '') FROM mcp_ai_changes WHERE id = $1`, change)
}

func (r *mcpPermRig) moves(finding string) string {
	return r.one(`SELECT count(*)::text FROM finding_activities WHERE finding_id = $1 AND changes->>'new_status' IS NOT NULL`, finding)
}

// onlyPerms leaves p the named permissions and their right to use AI.
func (r *mcpPermRig) onlyPerms(p mcpPerson, perms ...string) {
	r.t.Helper()
	role := r.uid()
	r.exec(`INSERT INTO roles (id, tenant_id, slug, name) VALUES ($1::uuid, $2, $3, $3)`, role, r.tenantA.String(), "r"+role)
	for _, perm := range perms {
		r.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, role, perm)
	}
	r.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2
		AND role_id NOT IN (SELECT id FROM roles WHERE ai_level IS NOT NULL)`, p.id.String(), r.tenantA.String())
	r.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, p.id.String(), r.tenantA.String(), role)
	r.services.PermCache.Invalidate(r.t.Context(), r.tenantA.String(), p.id.String())
}

// Confirmed goes back to New, a claimed fix back to In progress, and the
// assignee and tags of the record go back with them.
func TestUndo_RestoresStatusReasonAndAssignee(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	confirm := r.newFinding(p)
	fix := r.inProgress(r.assetIn, p.id.String())
	r.aiConfirms(p, confirm)
	if out := r.act(p, "report_fix", map[string]any{"finding_ids": []string{fix}, "note": "patched"}); r.statusOf(fix) != "fix_applied" {
		t.Fatalf("report fix: %.600s", out)
	}
	// As if the change had also assigned the finding and tagged it.
	r.exec(`UPDATE mcp_ai_changes SET old_assignee_id = NULL, tags_added = '{ai-tag}', tags_removed = '{was-there}'
		WHERE finding_id = $1`, confirm)
	r.exec(`UPDATE findings SET tags = '{ai-tag,kept}' WHERE id = $1`, confirm)
	a, b := r.recordOf(confirm), r.recordOf(fix)
	if a.run != b.run {
		t.Fatalf("two runs: %s, %s", a.run, b.run)
	}

	code, got := r.undo(p.web, a.run, a.id, b.id)
	if code != http.StatusOK || got[a.id].Result != "undone" || got[b.id].Result != "undone" ||
		got[a.id].FindingID != confirm || got[a.id].Status != "new" || got[b.id].Status != "in_progress" {
		t.Fatalf("undo: %d %+v", code, got)
	}
	if r.statusOf(confirm) != "new" || r.statusOf(fix) != "in_progress" {
		t.Errorf("status: %s, %s", r.statusOf(confirm), r.statusOf(fix))
	}
	if r.assigneeOf(confirm) != "" || r.assigneeOf(fix) != p.id.String() {
		t.Errorf("assignee: %q, %q", r.assigneeOf(confirm), r.assigneeOf(fix))
	}
	if tags := r.one(`SELECT array_to_string(ARRAY(SELECT unnest(tags) ORDER BY 1), ',') FROM findings WHERE id = $1`, confirm); tags != "kept,was-there" {
		t.Errorf("tags: %s", tags)
	}
	// The history gains the way back and loses nothing.
	if r.moves(confirm) != "2" || r.moves(fix) != "2" || r.undone(a.id) != p.id.String() {
		t.Errorf("history: %s, %s moves; undone by %q", r.moves(confirm), r.moves(fix), r.undone(a.id))
	}

	// A second time changes nothing.
	_, got = r.undo(p.web, a.run, a.id)
	if got[a.id].Result != "already_undone" || r.moves(confirm) != "2" {
		t.Errorf("again: %+v, %s moves", got, r.moves(confirm))
	}
}

// What a person changed since stays, with their name and the time.
func TestUndo_KeepsWhatAPersonTouched(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	moved, reassigned := r.newFinding(p), r.newFinding(p)
	r.aiConfirms(p, moved, reassigned)
	if code, body := r.call(p.web, http.MethodPatch, "/api/v1/findings/"+moved+"/status", map[string]any{"status": "in_progress"}); code != http.StatusOK {
		t.Fatalf("person moves: %d %s", code, body)
	}
	// A field the change did not touch is not a reason to leave the finding,
	// and keeps what the person put there.
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, reassigned, r.userA.String())
	r.act(p, "add_finding_comment", map[string]any{"finding_id": reassigned, "content": "kept"})
	a, b := r.recordOf(moved), r.recordOf(reassigned)

	_, got := r.undo(p.web, a.run, a.id, b.id)
	if got[a.id].Result != "changed" || got[a.id].ChangedBy != "p" || got[a.id].ChangedAt == "" {
		t.Errorf("touched: %+v", got[a.id])
	}
	if r.statusOf(moved) != "in_progress" || r.undone(a.id) != "" {
		t.Errorf("touched finding: %s, undone by %q", r.statusOf(moved), r.undone(a.id))
	}
	if got[b.id].Result != "undone" || r.statusOf(reassigned) != "new" || r.assigneeOf(reassigned) != r.userA.String() {
		t.Errorf("reassigned: %+v, %s, %s", got[b.id], r.statusOf(reassigned), r.assigneeOf(reassigned))
	}
	if n := r.one(`SELECT count(*)::text FROM finding_comments WHERE finding_id = $1`, reassigned); n != "1" {
		t.Errorf("comments: %s", n)
	}
}

// The right to change each finding is read when its turn comes.
func TestUndo_ReadsRightsFresh(t *testing.T) {
	r := newMCPRequestRig(t)

	t.Run("a finding leaves sight in the middle of the list", func(t *testing.T) {
		p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
		r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			p.id.String(), r.tenantA.String(), r.assetOut)
		far := r.seedFinding(r.tenantA, r.assetOut)
		r.exec(`UPDATE findings SET status = 'new', assigned_to = $2 WHERE id = $1`, far, p.id.String())
		near := r.newFinding(p)
		r.aiConfirms(p, far, near) // the newest, near, is taken back first
		r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, far, r.userA.String())
		a, b := r.recordOf(near), r.recordOf(far)

		owner, err := sql.Open("postgres", testdb.AdminURL())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = owner.Close() })
		name := "undo_loses_" + strings.ReplaceAll(near, "-", "")
		drop := func() {
			_, _ = owner.ExecContext(context.Background(), `DROP FUNCTION IF EXISTS `+name+` CASCADE`)
		}
		t.Cleanup(drop)
		if _, err := owner.ExecContext(context.Background(), `CREATE FUNCTION `+name+`() RETURNS trigger LANGUAGE plpgsql
			SECURITY DEFINER AS $$ BEGIN
				DELETE FROM user_accessible_assets WHERE user_id = '`+p.id.String()+`' AND asset_id = '`+r.assetOut+`';
				RETURN NEW;
			END $$;
			CREATE TRIGGER `+name+` AFTER UPDATE ON mcp_ai_changes FOR EACH ROW
				WHEN (NEW.id = '`+a.id+`') EXECUTE FUNCTION `+name+`()`); err != nil {
			t.Fatal(err)
		}

		_, got := r.undo(p.web, a.run, a.id, b.id)
		if got[a.id].Result != "undone" || got[b.id].Result != "not_found" {
			t.Errorf("results: %+v", got)
		}
		if r.statusOf(near) != "new" || r.statusOf(far) != "confirmed" || r.undone(b.id) != "" {
			t.Errorf("status: %s, %s", r.statusOf(near), r.statusOf(far))
		}
	})

	t.Run("a permission taken since the change", func(t *testing.T) {
		p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
		confirm := r.newFinding(p)
		fix := r.inProgress(r.assetIn, p.id.String())
		r.aiConfirms(p, confirm)
		if out := r.act(p, "report_fix", map[string]any{"finding_ids": []string{fix}, "note": "patched"}); r.statusOf(fix) != "fix_applied" {
			t.Fatalf("report fix: %.600s", out)
		}
		a, b := r.recordOf(confirm), r.recordOf(fix)
		// Left with the right to claim their own fix only.
		r.onlyPerms(p, "assets:read", "findings:read", "findings:fix_apply")

		code, got := r.undo(p.web, a.run, a.id, b.id)
		if code != http.StatusOK || got[a.id].Result != "not_allowed" || got[b.id].Result != "undone" {
			t.Errorf("results: %d %+v", code, got)
		}
		if r.statusOf(confirm) != "confirmed" || r.statusOf(fix) != "in_progress" {
			t.Errorf("status: %s, %s", r.statusOf(confirm), r.statusOf(fix))
		}
	})
}

// Another organization, and another person of this one, learn nothing.
func TestUndo_OtherTenantIs404(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	stranger := r.person(r.tenantB, r.slugB, "member", writeScopes...)
	colleague := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	id := r.newFinding(p)
	r.aiConfirms(p, id)
	a := r.recordOf(id)

	for who, token := range map[string]string{"another organization": stranger.web, "a colleague": colleague.web} {
		if code, _ := r.undo(token, a.run, a.id); code != http.StatusNotFound {
			t.Errorf("%s: %d", who, code)
		}
	}
	if code, _ := r.undo(p.web, shared.NewID().String(), a.id); code != http.StatusNotFound {
		t.Errorf("another run: %d", code)
	}
	if r.statusOf(id) != "confirmed" || r.undone(a.id) != "" {
		t.Errorf("%s, undone by %q", r.statusOf(id), r.undone(a.id))
	}
}

// The tool takes back only what its own connection changed. An application or
// an API key does not reach the route a person presses.
func TestUndo_AnotherConnectionIsRefused(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	id := r.newFinding(p)
	r.aiConfirms(p, id)
	a := r.recordOf(id)

	other := p
	other.app = r.connect(r.tenantA, p.id, writeScopes...)
	out := r.act(other, "undo_change", map[string]any{"change_ids": []string{a.id}})
	if !strings.Contains(out, "not_found") || r.statusOf(id) != "confirmed" {
		t.Errorf("another connection: %s: %.600s", r.statusOf(id), out)
	}
	for who, token := range map[string]string{"an application": p.app, "an API key": r.seedAPIKey(r.tenantA, p.id)} {
		if code, _ := r.call(token, http.MethodPost, undoPath(a.run), map[string]any{"change_ids": []string{a.id}}); code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Errorf("%s: %d", who, code)
		}
	}
	if r.statusOf(id) != "confirmed" || r.undone(a.id) != "" {
		t.Fatalf("%s, undone by %q", r.statusOf(id), r.undone(a.id))
	}
	// The person takes it back themselves.
	if _, got := r.undo(p.web, a.run, a.id); got[a.id].Result != "undone" || r.statusOf(id) != "new" {
		t.Errorf("the person: %+v, %s", got, r.statusOf(id))
	}
}

// A change that cannot be taken back says why, and the others go on.
func TestUndo_EachChangeHasItsOwnResult(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	good, merged, deleted, old, closed := r.newFinding(p), r.newFinding(p), r.newFinding(p), r.newFinding(p), r.newFinding(p)
	r.aiConfirms(p, good, merged, deleted, old, closed)
	records := map[string]aiRecord{}
	for _, f := range []string{good, merged, deleted, old, closed} {
		records[f] = r.recordOf(f)
	}
	r.exec(`UPDATE findings SET status = 'duplicate', duplicate_of = $2 WHERE id = $1`, merged, good)
	r.exec(`DELETE FROM findings WHERE id = $1`, deleted)
	r.exec(`UPDATE mcp_ai_changes SET created_at = now() - interval '31 days' WHERE finding_id = $1`, old)
	r.exec(`UPDATE mcp_ai_changes SET old_status = 'resolved' WHERE finding_id = $1`, closed)

	want := map[string]string{good: "undone", merged: "merged", deleted: "deleted", old: "too_old", closed: "not_undoable"}
	unknown := shared.NewID().String()
	ids := []string{unknown}
	for f := range want {
		ids = append(ids, records[f].id)
	}
	code, got := r.undo(p.web, records[good].run, ids...)
	if code != http.StatusOK || got[unknown].Result != "not_found" {
		t.Fatalf("%d %+v", code, got)
	}
	for f, result := range want {
		if got[records[f].id].Result != result {
			t.Errorf("%s: %+v", result, got[records[f].id])
		}
	}
	if got[records[merged].id].Surviving != good {
		t.Errorf("surviving finding: %+v", got[records[merged].id])
	}
	if r.statusOf(merged) != "duplicate" || r.statusOf(old) != "confirmed" || r.statusOf(closed) != "confirmed" {
		t.Errorf("status: %s, %s, %s", r.statusOf(merged), r.statusOf(old), r.statusOf(closed))
	}

	many := make([]string, 201)
	for i := range many {
		many[i] = shared.NewID().String()
	}
	for _, list := range [][]string{{}, many, {"not-an-id"}} {
		if code, _ := r.undo(p.web, records[good].run, list...); code != http.StatusBadRequest {
			t.Errorf("list of %d: %d", len(list), code)
		}
	}
}

// Of two undos at once one does it and the other is told so.
func TestUndo_ConcurrentHasOneWinner(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	findings := []string{r.newFinding(p), r.newFinding(p), r.newFinding(p), r.newFinding(p)}
	r.aiConfirms(p, findings...)
	ids := make([]string, len(findings))
	for i, f := range findings {
		ids[i] = r.recordOf(f).id
	}
	run := r.recordOf(findings[0]).run

	var wg sync.WaitGroup
	got := make([]map[string]undoResult, 2)
	for i := range got {
		wg.Go(func() { _, got[i] = r.undo(p.web, run, ids...) })
	}
	wg.Wait()
	for i, f := range findings {
		one, two := got[0][ids[i]].Result, got[1][ids[i]].Result
		if (one != "undone" || two != "already_undone") && (one != "already_undone" || two != "undone") {
			t.Errorf("results: %q, %q", one, two)
		}
		if r.statusOf(f) != "new" || r.moves(f) != "2" {
			t.Errorf("%s, %s moves", r.statusOf(f), r.moves(f))
		}
	}
}

// The application is told the id of what it changed, and can take it back,
// asking the person first when that is what they set.
func TestUndo_TheToolTakesBackItsOwnChanges(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	one, two, three := r.newFinding(p), r.newFinding(p), r.newFinding(p)
	fix := r.inProgress(r.assetIn, p.id.String())

	single := r.act(p, "update_findings", map[string]any{"finding_ids": []string{one}, "status": "confirmed"})
	list := r.act(p, "update_findings", map[string]any{"changes": []map[string]any{
		{"finding_id": two, "status": "confirmed"}, {"finding_id": three, "status": "confirmed"}}})
	claim := r.act(p, "report_fix", map[string]any{"finding_ids": []string{fix}, "note": "patched"})
	for name, c := range map[string]struct {
		out, finding string
	}{"one": {single, one}, "two": {list, two}, "three": {list, three}, "a fix": {claim, fix}} {
		rec := r.recordOf(c.finding)
		if !strings.Contains(c.out, rec.id) || !strings.Contains(c.out, rec.run) || !strings.Contains(c.out, `"change_id"`) || !strings.Contains(c.out, `"run_id"`) {
			t.Errorf("%s: answer names no change: %.600s", name, c.out)
		}
	}

	out := r.act(p, "undo_change", map[string]any{"change_ids": []string{r.recordOf(two).id, r.recordOf(fix).id}})
	if r.statusOf(two) != "new" || r.statusOf(fix) != "in_progress" || !strings.Contains(out, `"result":"undone"`) {
		t.Fatalf("undo_change: %s, %s: %.600s", r.statusOf(two), r.statusOf(fix), out)
	}
	// Taking back is not a change to take back.
	if r.aiChanges(p) != "4" {
		t.Errorf("records: %s", r.aiChanges(p))
	}

	r.asking(p)
	args := map[string]any{"change_ids": []string{r.recordOf(one).id}}
	asked := r.act(p, "undo_change", args)
	if confirmationID(asked) == "" || r.statusOf(one) != "confirmed" {
		t.Fatalf("asks first: %s: %.600s", r.statusOf(one), asked)
	}
	out = r.confirmed(p, "undo_change", args)
	if r.statusOf(one) != "new" {
		t.Errorf("after the press: %s: %.600s", r.statusOf(one), out)
	}
}

// A decision applied at once names its change, and taking it back takes the
// end of the acceptance it set with it (R34, R35, R39).
func TestUndo_AnOwnDecision(t *testing.T) {
	r := newMCPRequestRig(t)
	r.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'), '{finding_approvals}',
		'{"fp_approval":"off","accept_approval":"off"}') WHERE id = $1`, r.tenantA.String())
	admin := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	decide := func(id string, days int) string {
		return r.act(admin, "propose_finding_status", map[string]any{"finding_id": id, "status": "accepted",
			"closure_reason": string(vulnerability.PersonClosureReasons(vulnerability.FindingStatusAccepted)[0]),
			"justification":  "The service is retired next month; the risk is accepted until then.",
			"expires_at":     time.Now().Add(time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339)})
	}
	accept := func() (string, string) {
		id := r.newFinding(admin)
		r.aiConfirms(admin, id)
		out := decide(id, 14)
		if r.statusOf(id) != "accepted" {
			t.Fatalf("accept: %.600s", out)
		}
		return id, out
	}
	closed := func(id string) string {
		return r.one(`SELECT concat_ws('|', closure_reason, acceptance_expires_at) FROM findings WHERE id = $1`, id)
	}

	id, out := accept()
	rec := r.recordOf(id)
	if !strings.Contains(out, rec.id) || !strings.Contains(out, rec.run) || !strings.Contains(out, `"change_id"`) {
		t.Errorf("answer names no change: %.600s", out)
	}
	out = r.act(admin, "undo_change", map[string]any{"change_ids": []string{rec.id}})
	if r.statusOf(id) != "confirmed" || closed(id) != "" {
		t.Errorf("taken back: %s, left %q: %.600s", r.statusOf(id), closed(id), out)
	}

	// The same risk accepted again, with a later end: there is no open status
	// to go back to, and nothing says it was taken back.
	id, _ = accept()
	first := r.recordOf(id).id
	out = decide(id, 20)
	if again := r.recordOf(id).id; again != first {
		out = r.act(admin, "undo_change", map[string]any{"change_ids": []string{again}})
		if r.statusOf(id) != "accepted" || !strings.Contains(out, `"result":"not_undoable"`) || r.undone(again) != "" {
			t.Errorf("accepted again: %s: %.600s", r.statusOf(id), out)
		}
	} else {
		t.Logf("a second acceptance is not applied: %.600s", out)
	}

	// An end a person moved since stays.
	id, _ = accept()
	r.exec(`UPDATE findings SET acceptance_expires_at = acceptance_expires_at + interval '1 day' WHERE id = $1`, id)
	out = r.act(admin, "undo_change", map[string]any{"change_ids": []string{r.recordOf(id).id}})
	if r.statusOf(id) != "accepted" || !strings.Contains(out, `"result":"changed"`) {
		t.Errorf("moved end: %s: %.600s", r.statusOf(id), out)
	}
}
