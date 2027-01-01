package server

import (
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// A connected application makes the changes its person may make at once. It
// asks first only where the organization or the person switched that on
// (docs/specs/ai-acts.md).

var writeScopes = []mcpoauth.Scope{mcpoauth.ScopeRead, mcpoauth.ScopeWrite}

func TestMCP_AChangeRunsAtOnce(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	id := r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET severity = 'critical', status = 'new', assigned_to = $2 WHERE id = $1`, id, p.id.String())
	waiting := func() string {
		return r.one(`SELECT count(*)::text FROM mcp_action_confirmations WHERE user_id = $1 AND status = 'pending'`, p.id.String())
	}

	out := r.act(p, "update_findings", map[string]any{"finding_ids": []string{id}, "status": "confirmed"})
	if r.statusOf(id) != "confirmed" || !strings.Contains(out, `"state":"done"`) || !strings.Contains(out, id) || waiting() != "0" {
		t.Fatalf("confirm a Critical finding: %s, %s waiting: %.600s", r.statusOf(id), waiting(), out)
	}
	// The history names the person and the application.
	if got := r.one(`SELECT concat_ws('|', actor_id, via_id IS NOT NULL) FROM finding_activities
		WHERE finding_id = $1 AND changes->>'new_status' = 'confirmed'`, id); got != p.id.String()+"|t" {
		t.Errorf("history: %s", got)
	}

	r.exec(`UPDATE findings SET status = 'in_progress' WHERE id = $1`, id)
	checks := r.follows(id)
	fix := map[string]any{"finding_ids": []string{id}, "note": "patched"}
	var wg sync.WaitGroup
	answers := make([]string, 4)
	for i := range answers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, answers[i] = r.appCall(p, "report_fix", fix)
		}()
	}
	wg.Wait()
	done := 0
	for _, a := range answers {
		if strings.Contains(a, `\"reported\":1`) {
			done++
		}
	}
	// Sent four times at once, and once more: it happens once.
	again := r.act(p, "report_fix", fix)
	moves := r.one(`SELECT count(*)::text FROM finding_activities WHERE finding_id = $1 AND changes->>'new_status' = 'fix_applied'`, id)
	if r.statusOf(id) != "fix_applied" || done != 1 || moves != "1" || len(checks.ids) != 1 || r.ticketJobs(id) != "1" {
		t.Errorf("%s, %d calls reported, %s moves, %d checks, %s ticket updates; again: %.400s; %.600s",
			r.statusOf(id), done, moves, len(checks.ids), r.ticketJobs(id), again, strings.Join(answers, "\n"))
	}
	if got := r.one(`SELECT count(*)::text FROM notifications WHERE audience_id = $1 AND message_code = 'mcp.acted'`, p.id.String()); got != "1" {
		t.Errorf("the person was told %s times", got)
	}
	if waiting() != "0" {
		t.Errorf("%s confirmations wait", waiting())
	}
}

// The rules of the act are those of the confirmed path, also when it runs at
// once.
func TestMCP_AChangeAtOnceKeepsTheRules(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", writeScopes...)
	r.fixNeedsNote(20)
	mine := r.inProgress(r.assetIn, p.id.String())
	theirs := r.inProgress(r.assetIn, r.userA.String())
	hidden := r.inProgress(r.assetOut, r.userA.String())
	// Theirs, on an asset outside their scope: its assignee may act on it.
	assigned := r.inProgress(r.assetOut, p.id.String())
	for name, c := range map[string]struct{ id, note, want string }{
		"a note too short":     {mine, "short", "at least 20 characters"},
		"somebody else's":      {theirs, "upgraded the library to 2.4.1", "forbidden"},
		"out of their assets":  {hidden, "upgraded the library to 2.4.1", "not_found"},
		"another organization": {r.findingB, "upgraded the library to 2.4.1", "not_found"},
	} {
		if out := r.act(p, "report_fix", map[string]any{"finding_ids": []string{c.id}, "note": c.note}); !strings.Contains(out, c.want) {
			t.Errorf("%s: %.600s", name, out)
		}
	}
	for _, id := range []string{mine, theirs, hidden} {
		if r.statusOf(id) != "in_progress" {
			t.Errorf("a refused call moved %s", id)
		}
	}
	out := r.act(p, "report_fix", map[string]any{"finding_ids": []string{assigned}, "note": "upgraded the library to 2.4.1"})
	if r.statusOf(assigned) != "fix_applied" {
		t.Errorf("assigned to them outside their assets: %s: %.600s", r.statusOf(assigned), out)
	}
}

// The person's switch and the organization's choice bring the question back.
func TestMCP_AskingIsSwitchedOn(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	id := r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET status = 'new', assigned_to = $2 WHERE id = $1`, id, p.id.String())
	fixed := r.inProgress(r.assetIn, p.id.String())
	calls := map[string]map[string]any{
		"update_findings":        {"finding_ids": []string{id}, "status": "confirmed"},
		"report_fix":             {"finding_ids": []string{fixed}, "note": "patched"},
		"add_finding_comment":    {"finding_id": id, "content": "seen"},
		"propose_finding_status": {"finding_id": id, "status": "false_positive", "closure_reason": "detection_error", "justification": "x"},
	}
	asksAll := func(when string) {
		t.Helper()
		for tool, args := range calls {
			if out := r.act(p, tool, args); !strings.Contains(out, "confirmation_required") {
				t.Errorf("%s, %s did not ask: %.600s", when, tool, out)
			}
		}
		if r.statusOf(id) != "new" || r.statusOf(fixed) != "in_progress" ||
			r.one(`SELECT count(*)::text FROM finding_comments WHERE finding_id = $1`, id) != "0" ||
			r.one(`SELECT count(*)::text FROM finding_status_approvals WHERE finding_id = $1`, id) != "0" {
			t.Fatalf("%s: something changed", when)
		}
		// Only a few changes of a connection wait at a time.
		r.exec(`UPDATE mcp_action_confirmations SET status = 'denied', decided_at = now() WHERE user_id = $1`, p.id.String())
	}
	grant := r.one(`SELECT id::text FROM mcp_oauth_grants WHERE user_id = $1`, p.id.String())
	r.exec(`UPDATE mcp_oauth_grants SET ask_first = true WHERE id = $1`, grant)
	asksAll("the person asks")
	r.exec(`UPDATE mcp_oauth_grants SET ask_first = NULL WHERE id = $1`, grant)
	r.setActs("ask_all", `{}`)
	asksAll("the organization asks before every change")
	r.setActs("normal", `{"status":"ask","fix":"ask","comment":"ask","request":"ask"}`)
	asksAll("the organization asks for these kinds")
	r.setActs("normal", `{}`)
}

// An application cannot reach the routes that change the scan scope.
func TestMCP_NoTokenReachesTheScope(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	for _, path := range []string{"/api/v1/scope/targets", "/api/v1/scope/exclusions", "/api/v1/programs/subscriptions"} {
		if code, body := r.call(p.app, http.MethodPost, path, map[string]any{"type": "domain", "pattern": "xo.test"}); code != http.StatusUnauthorized {
			t.Errorf("%s: %d %.300s", path, code, body)
		}
	}
}

// A change nobody was asked about is the person's decision, but nobody looked
// at the finding: it takes no reviewer's place. A press takes it.
func TestMCP_AnUnaskedChangeTakesNoReviewersPlace(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	other := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	finding := func() string {
		id := r.seedFinding(r.tenantA, r.assetIn)
		r.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, id)
		return id
	}
	reviewer := func(id string) string {
		return r.one(`SELECT COALESCE(reviewer_id::text, '') FROM findings WHERE id = $1`, id)
	}
	who := func(id string) string {
		return r.one(`SELECT concat_ws('|', actor_id, via_id IS NOT NULL) FROM finding_activities
			WHERE finding_id = $1 AND changes->>'new_status' = 'confirmed'`, id)
	}
	confirm := func(id string) map[string]any {
		return map[string]any{"finding_ids": []string{id}, "status": "confirmed"}
	}

	empty, taken := finding(), finding()
	r.exec(`UPDATE findings SET reviewer_id = $2 WHERE id = $1`, taken, other.id.String())
	for id, want := range map[string]string{empty: "", taken: other.id.String()} {
		out := r.act(p, "update_findings", confirm(id))
		if r.statusOf(id) != "confirmed" || confirmationID(out) != "" {
			t.Fatalf("at once: %s: %.600s", r.statusOf(id), out)
		}
		if got := reviewer(id); got != want {
			t.Errorf("the reviewer after an unasked change: %q, want %q", got, want)
		}
		if got := who(id); got != p.id.String()+"|t" {
			t.Errorf("history: %q", got)
		}
	}

	r.asking(p)
	id := finding()
	if out := r.act(p, "update_findings", confirm(id)); confirmationID(out) == "" || r.statusOf(id) != "new" {
		t.Fatalf("asking on: %s: %.600s", r.statusOf(id), out)
	}
	out := r.confirmed(p, "update_findings", confirm(id))
	if r.statusOf(id) != "confirmed" || reviewer(id) != p.id.String() || who(id) != p.id.String()+"|t" {
		t.Errorf("after the press: %s, reviewer %q, history %q: %.600s", r.statusOf(id), reviewer(id), who(id), out)
	}
}
