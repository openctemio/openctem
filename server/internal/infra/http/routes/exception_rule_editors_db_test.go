package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// A person who changed what a waiting exception matches (rule id, tool or
// path) does not approve it: they are refused like its requester. A change of
// the name, the note or the end does not count, and neither does a field sent
// with the value it already had.

func (h *rulePolicyHarness) levels(org, fp, accept string) {
	h.t.Helper()
	h.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{finding_approvals}',
		settings->'finding_approvals' || jsonb_build_object('fp_approval', $2::text, 'accept_approval', $3::text)) WHERE id = $1`, org, fp, accept)
}

func (h *rulePolicyHarness) editRule(u policyUser, id, body string, want int) ruleOut {
	h.t.Helper()
	resp := h.expect(u, http.MethodPut, "/api/v1/suppressions/"+id, body, want)
	var out ruleOut
	if want == http.StatusOK {
		if err := json.Unmarshal([]byte(resp), &out); err != nil {
			h.t.Fatal(err)
		}
	}
	return out
}

func (h *rulePolicyHarness) refused(u policyUser, id, reason string) {
	h.t.Helper()
	if got := h.getRule(u, id).Refusal; got == nil || got.Reason != reason {
		h.t.Fatalf("read before approving: refusal %+v, want %s", got, reason)
	}
	_, body := h.approveRule(u, id, http.StatusForbidden)
	if code, got := refusalReason(h.t, body); code != "APPROVER_NOT_ELIGIBLE" || got != reason {
		h.t.Fatalf("approval: %s, want %s", body, reason)
	}
}

func (h *rulePolicyHarness) findingStatus(id string) string {
	h.t.Helper()
	var st string
	if err := h.db.QueryRowContext(context.Background(), `SELECT status FROM findings WHERE id = $1`, id).Scan(&st); err != nil {
		h.t.Fatal(err)
	}
	return st
}

func TestExceptionEditors_EveryEditorIsRefused_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org, other := h.org(), h.org()
	a, b, c, d := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
	outsider := h.member(other, "owner")
	h.matchedFinding(org, "go.edit", "low")

	r := h.createRule(a, "false_positive", "test_or_example_code", "go.edit", http.StatusCreated)
	h.editRule(b, r.ID, `{"path_pattern":"src/**"}`, http.StatusOK)
	h.refused(b, r.ID, "editor")
	if n := countAudit(h.authzPolicyHarness, org, "suppression_rule.approval_refused"); n != 1 {
		t.Fatalf("refusal recorded %d times", n)
	}
	// Somebody else changes another field after b: both are refused.
	h.editRule(c, r.ID, `{"tool_name":"Semgrep"}`, http.StatusOK)
	h.refused(b, r.ID, "editor")
	h.refused(c, r.ID, "editor")
	h.refused(a, r.ID, "requester")
	cur := h.getRule(d, r.ID)
	h.expect(outsider, http.MethodPost, "/api/v1/suppressions/"+r.ID+"/approve", `{"reviewed_updated_at":"`+cur.UpdatedAt+`"}`, http.StatusNotFound)
	if out, _ := h.approveRule(d, r.ID, http.StatusOK); out.Status != "approved" {
		t.Fatalf("approval by a person who changed nothing: %+v", out)
	}
	// An approved exception cannot be edited: its approvals never cover a
	// wider match.
	for _, body := range []string{`{"path_pattern":"**"}`, `{"rule_id":"go.*"}`, `{"tool_name":""}`} {
		if code, resp := h.do(d, http.MethodPut, "/api/v1/suppressions/"+r.ID, body); code < 400 || code >= 500 {
			t.Fatalf("edit %s of an approved exception: %d %s", body, code, resp)
		}
	}
}

func TestExceptionEditors_OtherFieldsDoNotCount_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a, b := h.member(org, "admin"), h.member(org, "admin")
	h.matchedFinding(org, "go.other", "low")
	r := h.createRule(a, "false_positive", "test_or_example_code", "go.other", http.StatusCreated)
	h.editRule(b, r.ID, `{"name":"clearer name","description":"the matched code is generated test scaffolding, checked","rule_id":"go.other","tool_name":"semgrep","path_pattern":""}`, http.StatusOK)
	if got := h.getRule(b, r.ID).Refusal; got != nil {
		t.Fatalf("refused after a change of the name and the note: %+v", got)
	}
	if out, _ := h.approveRule(b, r.ID, http.StatusOK); out.Status != "approved" {
		t.Fatalf("approval: %+v", out)
	}
}

// With two approvals needed, an editor counts for neither.
func TestExceptionEditors_CountForNoApproval_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	a, b, c, d := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
	h.matchedFinding(org, "go.two", "critical")
	r := h.createRule(a, "accepted_risk", "compensating_control", "go.two", http.StatusCreated)
	h.editRule(b, r.ID, `{"path_pattern":"src/**"}`, http.StatusOK)
	h.refused(b, r.ID, "editor")
	if out, _ := h.approveRule(c, r.ID, http.StatusOK); out.Status != "pending" || out.Collected != 1 {
		t.Fatalf("first approval: %+v", out)
	}
	h.refused(b, r.ID, "editor")
	if out, _ := h.approveRule(d, r.ID, http.StatusOK); out.Status != "approved" {
		t.Fatalf("second approval: %+v", out)
	}
}

// The only active person of an organization, an owner, approves an exception
// they changed the way they approve their own: a reason and a fresh code.
func TestExceptionEditors_SoleOwner_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	owner, left := h.member(org, "owner"), h.member(org, "admin")
	h.matchedFinding(org, "go.sole", "low")
	r := h.createRule(left, "false_positive", "test_or_example_code", "go.sole", http.StatusCreated)
	h.editRule(owner, r.ID, `{"path_pattern":"src/**"}`, http.StatusOK)
	h.exec(`UPDATE tenant_members SET status = 'suspended', suspended_at = now() - interval '8 days' WHERE user_id = $1`, left.id)
	approve := func(extra string, want int) {
		t.Helper()
		cur := h.getRule(owner, r.ID)
		h.expect(owner, http.MethodPost, "/api/v1/suppressions/"+r.ID+"/approve", `{"reviewed_updated_at":"`+cur.UpdatedAt+`"`+extra+`}`, want)
	}
	approve(``, http.StatusBadRequest)
	approve(`,"self_approval_reason":"the author left","totp_code":"000000"`, http.StatusForbidden)
	if st := h.getRule(owner, r.ID).Status; st != "pending" {
		t.Fatalf("status %s after refused approvals", st)
	}
	approve(`,"self_approval_reason":"the author left","totp_code":"135790"`, http.StatusOK)
	if n := countAudit(h.authzPolicyHarness, org, "suppression_rule.self_approved"); n != 1 {
		t.Fatalf("own approval recorded %d times", n)
	}
}

// An edit can bring a waiting exception down to "one person decides": edited
// by its author alone it is decided as at creation, edited by somebody else it
// needs one other person.
func TestExceptionEditors_EditMakesItOnePerson_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	h.levels(org, "high_and_above", "high_and_above")
	a, b, c := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
	h.matchedFinding(org, "go.serious.a", "critical")
	low, _ := h.matchedFinding(org, "go.small.a", "low")
	r := h.createRule(a, "false_positive", "test_or_example_code", "go.serious.a", http.StatusCreated)
	if r.Status != "pending" {
		t.Fatalf("created: %+v", r)
	}
	if out := h.editRule(a, r.ID, `{"rule_id":"go.small.a"}`, http.StatusOK); out.Status != "approved" || out.Tier != "single" {
		t.Fatalf("edited by its author: %+v", out)
	}
	if st := h.findingStatus(low); st != "false_positive" {
		t.Fatalf("matched finding: %s", st)
	}
	if rows := h.auditRows(org, "suppression_rule.approved"); len(rows) != 1 || rows[0].severity != "high" || rows[0].actor != a.id {
		t.Fatalf("decided alone: %+v, want one entry of high severity", rows)
	}
	if v := h.auditMeta(org, "suppression_rule.approved", r.ID, "decided_alone"); v != "true" {
		t.Fatalf("decided_alone = %q", v)
	}

	h.matchedFinding(org, "go.serious.b", "critical")
	h.matchedFinding(org, "go.small.b", "low")
	r = h.createRule(a, "false_positive", "test_or_example_code", "go.serious.b", http.StatusCreated)
	if out := h.editRule(b, r.ID, `{"rule_id":"go.small.b"}`, http.StatusOK); out.Status != "pending" || out.Required != 1 {
		t.Fatalf("edited by somebody else: %+v", out)
	}
	if n := countAudit(h.authzPolicyHarness, org, "suppression_rule.approved"); n != 1 {
		t.Fatalf("a rule that waits after somebody else's edit is recorded as approved (%d entries, want 1)", n)
	}
	h.refused(b, r.ID, "editor")
	h.refused(a, r.ID, "requester")
	if out, _ := h.approveRule(c, r.ID, http.StatusOK); out.Status != "approved" {
		t.Fatalf("approval by another person: %+v", out)
	}
}
