package routes

import (
	"context"
	"net/http"
	"testing"
)

// Suppression rules follow the organization's levels (research note 549
// OD-6): under "never", an owner or administrator's rule applies at once,
// decided alone (tier single); a rule made by someone who may not approve
// rules, or over a finding on an asset the requester owns, waits for
// another person; under "only for serious findings" a rule over a critical
// finding waits. Another organization's rules are not reached.
func TestRulePolicy_DecidedAloneUnderTheLevels_DB(t *testing.T) {
	h := newRulePolicyHarness(t)
	org := h.org()
	h.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{finding_approvals}',
		settings->'finding_approvals' || '{"fp_approval":"off","accept_approval":"off"}'::jsonb) WHERE id = $1`, org)
	admin := h.member(org, "admin")
	h.member(org, "admin")

	h.matchedFinding(org, "go.alone", "medium")
	alone := h.createRule(admin, "false_positive", "test_or_example_code", "go.alone", http.StatusCreated)
	if alone.Status != "approved" || alone.Tier != "single" || alone.Required != 0 {
		t.Fatalf("rule under level never: %+v, want approved alone", alone)
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM suppression_rule_audit a JOIN suppression_rules r ON r.id = a.suppression_rule_id
		WHERE r.tenant_id = $1 AND a.action = 'approved'`, org).Scan(&n); err != nil || n < 1 {
		t.Fatalf("decided-alone approval not recorded in the rule's audit (%d, %v)", n, err)
	}

	// The requester owns the matched asset: another person decides.
	_, asset := h.matchedFinding(org, "go.owned", "low")
	h.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, asset, admin.id)
	owned := h.createRule(admin, "false_positive", "test_or_example_code", "go.owned", http.StatusCreated)
	if owned.Status != "pending" || owned.Tier == "single" {
		t.Fatalf("rule over the requester's own asset: %+v, want pending", owned)
	}

	// Only for serious findings: a rule over a critical finding waits.
	h.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{finding_approvals,fp_approval}', '"high_and_above"') WHERE id = $1`, org)
	h.matchedFinding(org, "go.serious", "critical")
	serious := h.createRule(admin, "false_positive", "test_or_example_code", "go.serious", http.StatusCreated)
	if serious.Status != "pending" || serious.Tier == "single" {
		t.Fatalf("rule over a critical finding under high_and_above: %+v, want pending", serious)
	}
}
