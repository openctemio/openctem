package server

import (
	"strings"
	"testing"
)

// A person's own false positive through their application, through the real
// endpoint: done in one call, asked first where asking is on, and a request
// for someone who may not approve findings (docs/specs/ai-acts.md).
func TestMCP_AnOwnDecision(t *testing.T) {
	r := newMCPRequestRig(t)
	r.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'), '{finding_approvals}',
		'{"fp_approval":"off","accept_approval":"off"}') WHERE id = $1`, r.tenantA.String())
	admin := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	member := r.person(r.tenantA, r.slugA, "member", writeScopes...)
	args := func(severity string) (string, map[string]any) {
		id := r.seedFinding(r.tenantA, r.assetIn)
		r.exec(`UPDATE findings SET severity = $2, status = 'new' WHERE id = $1`, id, severity)
		return id, map[string]any{"finding_id": id, "status": "false_positive", "closure_reason": "detection_error", "justification": "the banner is the load balancer's"}
	}
	history := func(id string) string {
		return r.one(`SELECT COALESCE(string_agg(concat_ws('|', actor_id, via_id IS NOT NULL), ','), '') FROM finding_activities
			WHERE finding_id = $1 AND activity_type = 'approval_approved'`, id)
	}

	// The place of who checks the finding: a press fills it, a standing
	// permission does not.
	reviewer := func(id string) string {
		return r.one(`SELECT COALESCE(reviewer_id::text, '') FROM findings WHERE id = $1`, id)
	}

	id, call := args("critical")
	out := r.act(admin, "propose_finding_status", call)
	if r.statusOf(id) != "false_positive" || !strings.Contains(out, `"state":"done"`) || confirmationID(out) != "" {
		t.Fatalf("asking off: %s: %.600s", r.statusOf(id), out)
	}
	if got := history(id); got != admin.id.String()+"|t" {
		t.Errorf("history: %q", got)
	}
	if got := reviewer(id); got != "" {
		t.Errorf("an unasked decision took the reviewer's place: %s", got)
	}

	id, call = args("high")
	out = r.act(member, "propose_finding_status", call)
	if r.statusOf(id) != "new" || !strings.Contains(out, `"state":"waiting"`) ||
		r.one(`SELECT status FROM finding_status_approvals WHERE finding_id = $1`, id) != "pending" {
		t.Errorf("may not approve: %s: %.600s", r.statusOf(id), out)
	}

	r.asking(admin)
	id, call = args("critical")
	out = r.act(admin, "propose_finding_status", call)
	if confirmationID(out) == "" || r.statusOf(id) != "new" || r.one(`SELECT count(*)::text FROM finding_status_approvals WHERE finding_id = $1`, id) != "0" {
		t.Fatalf("asking on: %s: %.600s", r.statusOf(id), out)
	}
	out = r.confirmed(admin, "propose_finding_status", call)
	if r.statusOf(id) != "false_positive" || history(id) != admin.id.String()+"|t" {
		t.Errorf("after the confirmation: %s, history %q: %.600s", r.statusOf(id), history(id), out)
	}
	if got := reviewer(id); got != admin.id.String() {
		t.Errorf("the reviewer after a press: %q", got)
	}
}

// A decision applied at once leaves the record of the change it made; a
// request, and a decision the person pressed, leave none (R21, R22).
func TestAIChange_AnOwnDecisionAtOnce(t *testing.T) {
	r := newMCPRequestRig(t)
	r.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'), '{finding_approvals}',
		'{"fp_approval":"off","accept_approval":"off"}') WHERE id = $1`, r.tenantA.String())
	admin := r.person(r.tenantA, r.slugA, "admin", writeScopes...)
	args := func() (string, map[string]any) {
		id := r.newFinding(admin)
		return id, map[string]any{"finding_id": id, "status": "false_positive", "closure_reason": "detection_error",
			"justification": "seen by bob@example.com"}
	}

	id, call := args()
	out := r.act(admin, "propose_finding_status", call)
	row := r.one(`SELECT COALESCE(string_agg(concat_ws('|', user_id, grant_id, old_status, new_status,
		old_closure_reason IS NULL, new_closure_reason, reason LIKE 'seen by %', reason LIKE '%bob@example.com%'), ','), '')
		FROM mcp_ai_changes WHERE finding_id = $1`, id)
	want := admin.id.String() + "|" + r.grantOf(admin) + "|new|false_positive|t|detection_error|t|f"
	if r.statusOf(id) != "false_positive" || row != want {
		t.Errorf("at once: %s, record %q, want %q: %.600s", r.statusOf(id), row, want, out)
	}

	r.asking(admin)
	before := r.aiChanges(admin)
	id, call = args()
	out = r.confirmed(admin, "propose_finding_status", call)
	if r.statusOf(id) != "false_positive" || r.aiChanges(admin) != before {
		t.Errorf("pressed: %s, records %s then %s: %.600s", r.statusOf(id), before, r.aiChanges(admin), out)
	}
}
