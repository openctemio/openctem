package routes

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/controller"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Every step of a suppression rule is in the organization's audit log, not
// only in the rule's own trail: who asked for it, who edited or rejected it,
// and when it reached its end.

func (h *authzPolicyHarness) auditMeta(tenantID, action, ruleID, key string) string {
	h.t.Helper()
	var v string
	if err := h.db.QueryRowContext(context.Background(), `SELECT COALESCE(metadata->>$4, '') FROM audit_logs
		WHERE tenant_id = $1 AND action = $2 AND resource_id = $3`, tenantID, action, ruleID, key).Scan(&v); err != nil {
		h.t.Fatalf("%s metadata %s: %v", action, key, err)
	}
	return v
}

// auditText is everything the audit log keeps about one rule.
func (h *authzPolicyHarness) auditText(tenantID, ruleID string) string {
	h.t.Helper()
	var v string
	if err := h.db.QueryRowContext(context.Background(), `SELECT COALESCE(string_agg(to_jsonb(a)::text, E'\n'), '') FROM audit_logs a
		WHERE tenant_id = $1 AND resource_id = $2`, tenantID, ruleID).Scan(&v); err != nil {
		h.t.Fatal(err)
	}
	return v
}

func TestSuppressionRuleAuditLog_Created_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org, other := h.org(), h.org()
	admin, member := h.member(org, "admin"), h.member(org, "member")

	h.expect(member, http.MethodPost, "/api/v1/suppressions", `{"name":"n"}`, http.StatusForbidden)
	if rows := h.auditRows(org, "suppression_rule."); len(rows) != 0 {
		t.Fatalf("a refused request is recorded as a rule: %+v", rows)
	}
	r := h.createRule(admin, "false_positive", "detection_error", "go.audit", http.StatusCreated)
	requireAudited(t, h.auditRows(org, "suppression_rule."), r.ID, []auditRow{{action: "suppression_rule.created", actor: admin.id,
		after: map[string]any{"name": "rule go.audit", "rule_id": "go.audit", "tool_name": "semgrep", "reason_code": "detection_error",
			"suppression_type": "false_positive"}}})
	if rows := h.auditRows(other, "suppression_rule."); len(rows) != 0 {
		t.Fatalf("another organization got %+v", rows)
	}
}

// The organization's level lets the requester decide alone: the rule hides
// findings at once, so its approval is an entry too.
func TestSuppressionRuleAuditLog_DecidedAlone_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	h.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{finding_approvals}',
		settings->'finding_approvals' || '{"fp_approval":"off","accept_approval":"off"}'::jsonb) WHERE id = $1`, org)
	admin := h.member(org, "admin")
	h.member(org, "admin")
	r := h.createRule(admin, "false_positive", "test_or_example_code", "go.alone", http.StatusCreated)
	if r.Status != "approved" {
		t.Fatalf("rule: %+v, want approved at creation", r)
	}
	requireAudited(t, h.auditRows(org, "suppression_rule."), r.ID, []auditRow{
		{action: "suppression_rule.created", actor: admin.id, after: map[string]any{"rule_id": "go.alone"}},
		{action: "suppression_rule.approved", actor: admin.id}})
	if v := h.auditMeta(org, "suppression_rule.approved", r.ID, "decided_alone"); v != "true" {
		t.Fatalf("decided_alone = %q", v)
	}
}

func TestSuppressionRuleAuditLog_Edited_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org, other := h.org(), h.org()
	admin, editor, stranger := h.member(org, "admin"), h.member(org, "admin"), h.member(other, "owner")
	r := h.createRule(admin, "false_positive", "detection_error", "go.edit", http.StatusCreated)
	path := "/api/v1/suppressions/" + r.ID

	h.expect(stranger, http.MethodPut, path, `{"rule_id":"*"}`, http.StatusNotFound)
	h.expect(editor, http.MethodPut, path, `{"rule_id":"go.edit"}`, http.StatusOK) // nothing changes
	if rows := h.auditRows(org, "suppression_rule.updated"); len(rows) != 0 {
		t.Fatalf("an edit that changed nothing is recorded: %+v", rows)
	}
	h.expect(editor, http.MethodPut, path, `{"rule_id":"go.*","path_pattern":"src/**"}`, http.StatusOK)
	rows := h.auditRows(org, "suppression_rule.updated")
	requireAudited(t, rows, r.ID, []auditRow{{action: "suppression_rule.updated", actor: editor.id,
		before: map[string]any{"rule_id": "go.edit", "path_pattern": nil},
		after:  map[string]any{"rule_id": "go.*", "path_pattern": "src/**"}}})
	if _, ok := rows[0].after["name"]; ok {
		t.Fatalf("an unchanged field is recorded: %+v", rows[0].after)
	}
	if rows := h.auditRows(other, "suppression_rule."); len(rows) != 0 {
		t.Fatalf("another organization got %+v", rows)
	}
}

func TestSuppressionRuleAuditLog_Rejected_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	admin, approver := h.member(org, "admin"), h.member(org, "admin")
	r := h.createRule(admin, "false_positive", "detection_error", "go.no", http.StatusCreated)
	h.expect(approver, http.MethodPost, "/api/v1/suppressions/"+r.ID+"/reject", `{"reason":"too broad"}`, http.StatusOK)
	requireAudited(t, h.auditRows(org, "suppression_rule.rejected"), r.ID,
		[]auditRow{{action: "suppression_rule.rejected", actor: approver.id}})
	if row := h.auditText(org, r.ID); strings.Contains(row, "too broad") {
		t.Fatalf("the free-text reason is copied to the audit log: %s", row)
	}
	if v := h.auditMeta(org, "suppression_rule.rejected", r.ID, "requested_by"); v != admin.id {
		t.Fatalf("requested_by = %q, want %s", v, admin.id)
	}
}

type noExclusions struct{ scope.ExclusionRepository }

func (noExclusions) ExpireOld(context.Context) error { return nil }

func TestSuppressionRuleAuditLog_Expired_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org, other := h.org(), h.org()
	admin, approver := h.member(org, "admin"), h.member(org, "admin")
	r := h.createRule(admin, "false_positive", "detection_error", "go.end", http.StatusCreated)
	h.approveRule(approver, r.ID, http.StatusOK)
	h.exec(`UPDATE suppression_rules SET expires_at = now() - interval '1 minute' WHERE id = $1`, r.ID)

	log := logger.NewNop()
	sweep := controller.NewDataExpirationController(h.repo, noExclusions{}, nil, &controller.DataExpirationControllerConfig{Interval: time.Hour}).
		SetAuditLog(auditapp.NewAuditService(postgres.NewAuditRepository(&postgres.DB{DB: h.db}), log))
	for range 2 { // the second sweep finds nothing
		if _, err := sweep.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	requireAudited(t, h.auditRows(org, "suppression_rule.expired"), r.ID, []auditRow{{action: "suppression_rule.expired"}})
	if v := h.auditMeta(org, "suppression_rule.expired", r.ID, "expires_at"); v == "" {
		t.Fatal("the entry does not say when the rule ended")
	}
	if rows := h.auditRows(other, "suppression_rule."); len(rows) != 0 {
		t.Fatalf("another organization got %+v", rows)
	}
}

// The audit log keeps an entry after the rule is edited, and its readers need
// not be readers of rules: the note never gets there, and a secret typed into
// another field is masked.
func TestSuppressionRuleAuditLog_NoSecretText_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	admin := h.member(org, "admin")
	key := "AKIA" + "IOSFODNN7EXAMPLE"
	id := decodeID(t, h.expect(admin, http.MethodPost, "/api/v1/suppressions", `{"name":"key `+key+`","suppression_type":"false_positive",
		"reason_code":"detection_error","description":"the old hunter-two value is dead","tool_name":"semgrep","path_pattern":"conf/`+key+`/**"}`, http.StatusCreated))
	h.expect(admin, http.MethodPut, "/api/v1/suppressions/"+id,
		`{"name":"clean","description":"the old hunter-three value is dead","path_pattern":"conf/**"}`, http.StatusOK)

	kept := h.auditText(org, id)
	for _, leak := range []string{key, "hunter-two", "hunter-three"} {
		if strings.Contains(kept, leak) {
			t.Errorf("the audit log keeps %q: %s", leak, kept)
		}
	}
	for _, want := range []string{"conf/[REDACTED]/**", `"description": "[changed]"`} {
		if !strings.Contains(kept, want) {
			t.Errorf("the audit log lacks %s: %s", want, kept)
		}
	}
}

// The rule is saved before its requester's own approval. When that approval
// fails the answer is the saved rule, waiting: an error would make the person
// try again and leave two rules.
func TestSuppressionRule_DecidedAloneFails_IsSavedAndWaits_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	h.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{finding_approvals}',
		settings->'finding_approvals' || '{"fp_approval":"off","accept_approval":"off"}'::jsonb) WHERE id = $1`, org)
	admin, second := h.member(org, "admin"), h.member(org, "admin")
	h.policy.failOn.Store(h.policy.calls.Load() + 2) // the first call stamps the tier, the second approves

	r := h.createRule(admin, "false_positive", "test_or_example_code", "go.fails", http.StatusCreated)
	if r.ID == "" || r.Status != "pending" {
		t.Fatalf("answer: %+v, want the saved rule, pending", r)
	}
	if got := h.getRule(admin, r.ID); got.Status != "pending" {
		t.Fatalf("stored rule: %+v", got)
	}
	requireAudited(t, h.auditRows(org, "suppression_rule."), r.ID,
		[]auditRow{{action: "suppression_rule.created", actor: admin.id, after: map[string]any{"rule_id": "go.fails"}}})
	h.approveRule(admin, r.ID, http.StatusForbidden)
	if out, _ := h.approveRule(second, r.ID, http.StatusOK); out.Status != "approved" {
		t.Fatalf("the waiting rule cannot be approved: %+v", out)
	}
}

// The organization lets one person decide after a rule was asked for: the
// waiting rule is still decided by another person, and somebody can.
func TestSuppressionRule_WaitsWhileTheLevelRelaxes_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	admin, second := h.member(org, "admin"), h.member(org, "admin")
	r := h.createRule(admin, "false_positive", "test_or_example_code", "go.relaxed", http.StatusCreated)
	if r.Status != "pending" || r.Tier == "single" {
		t.Fatalf("the rule does not wait for a second person: %+v", r)
	}
	h.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{finding_approvals}',
		settings->'finding_approvals' || '{"fp_approval":"off","accept_approval":"off"}'::jsonb) WHERE id = $1`, org)

	if got := h.getRule(admin, r.ID); got.Refusal == nil || got.Refusal.Reason != "requester" {
		t.Fatalf("the requester is not told why they cannot approve: %+v", got.Refusal)
	}
	h.approveRule(admin, r.ID, http.StatusForbidden)
	if got := h.getRule(second, r.ID); got.Refusal != nil {
		t.Fatalf("a second person is refused: %+v", got.Refusal)
	}
	if out, _ := h.approveRule(second, r.ID, http.StatusOK); out.Status != "approved" {
		t.Fatalf("the waiting rule cannot be approved: %+v", out)
	}
}

// The level lets one person decide, the rule waits and somebody else changed
// what it matches, before or after the level relaxed: neither the requester
// nor the editor approves it, a third eligible person may.
func TestSuppressionRule_WaitsForAThirdPersonAfterAnEdit_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	for _, editFirst := range []bool{true, false} {
		org := h.org()
		requester, editor, third := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "admin")
		r := h.createRule(requester, "false_positive", "test_or_example_code", "go.joined", http.StatusCreated)
		edit := func() { h.editRule(editor, r.ID, `{"path_pattern":"src/**"}`, http.StatusOK) }
		if editFirst {
			edit()
		}
		h.levels(org, "off", "off")
		if !editFirst {
			edit()
		}
		if got := h.getRule(requester, r.ID); got.Status != "pending" {
			t.Fatalf("edit first %v: %+v, want a waiting rule", editFirst, got)
		}
		h.refused(requester, r.ID, "requester")
		h.refused(editor, r.ID, "editor")
		if out, _ := h.approveRule(third, r.ID, http.StatusOK); out.Status != "approved" {
			t.Fatalf("edit first %v: a third person cannot approve: %+v", editFirst, out)
		}
	}
}

// An edit is saved before the approval its requester may give alone. When
// that approval fails the answer is the edited rule, waiting, and the edit is
// in the audit log: an error would read as "nothing was saved".
func TestSuppressionRule_EditDecidedAloneFails_IsSavedAndWaits_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	requester, second := h.member(org, "admin"), h.member(org, "admin")
	r := h.createRule(requester, "false_positive", "test_or_example_code", "go.editfails", http.StatusCreated)
	h.levels(org, "off", "off")
	h.policy.failOn.Store(h.policy.calls.Load() + 2) // the first call stamps the tier, the second approves

	if out := h.editRule(requester, r.ID, `{"path_pattern":"src/**"}`, http.StatusOK); out.ID != r.ID || out.Status != "pending" {
		t.Fatalf("answer: %+v, want the edited rule, pending", out)
	}
	requireAudited(t, h.auditRows(org, "suppression_rule.updated"), r.ID, []auditRow{{action: "suppression_rule.updated", actor: requester.id,
		before: map[string]any{"path_pattern": nil}, after: map[string]any{"path_pattern": "src/**"}}})
	if rows := h.auditRows(org, "suppression_rule.approved"); len(rows) != 0 {
		t.Fatalf("a rule that waits is recorded as approved: %+v", rows)
	}
	if out, _ := h.approveRule(second, r.ID, http.StatusOK); out.Status != "approved" {
		t.Fatalf("the waiting rule cannot be approved: %+v", out)
	}
}
