package routes

import (
	"context"
	"net/http"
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
	if v := h.auditMeta(org, "suppression_rule.rejected", r.ID, "reason"); v != "too broad" {
		t.Fatalf("reason = %q", v)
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
