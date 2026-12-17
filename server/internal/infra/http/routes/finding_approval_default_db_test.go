package routes

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// An organization that never saved an approval level has one person
// decide: an administrator marks a critical finding a false positive and
// accepts the risk of another alone, each audited as decided alone with the
// rule and the level. The floors stay: a member without findings:approve
// and the owner of the finding's asset still file a request for a second
// person; another organization's saved "Always" is not affected, and a
// saved level is kept exactly.
func TestFindingApprovals_DefaultIsOnePerson_DB(t *testing.T) {
	h := newAcceptPolicyHarness(t, nil)
	org := h.tenantWithDefaultLevels()
	saved := h.tenantWithFindings() // saved "Always" for both levels
	admin := h.member(org, "admin")
	writer := h.member(org, "member")
	h.customRoleMember(writer, org, permission.FindingsWrite, permission.FindingsRead)
	h.mintToken(&writer, org)
	savedAdmin := h.member(saved, "admin")

	// The settings say the default applies.
	body := h.expect(admin, "GET", "/api/v1/organization/settings/finding-approvals/", "", 200)
	for _, want := range []string{`"fp_approval":"off"`, `"fp_approval_default":true`, `"accept_approval":"off"`, `"accept_approval_default":true`} {
		if !strings.Contains(body, want) {
			t.Fatalf("settings %s lack %s", body, want)
		}
	}

	fp := h.newFinding(org, "critical")
	status, single, id := requestFP(h, admin, fp)
	if status != "approved" || !single || findingStatusOf(h, fp) != "false_positive" {
		t.Fatalf("default level, critical false positive: status %s single %v", status, single)
	}
	var rule, policy string
	var alone bool
	if err := h.db.QueryRowContext(context.Background(), `SELECT metadata->>'rule', metadata->>'policy', (metadata->>'decided_alone')::bool
		FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2 AND action = 'finding_approval.single_person_decided'`, org, id).
		Scan(&rule, &policy, &alone); err != nil {
		t.Fatalf("audit row of the decision made alone: %v", err)
	}
	if rule != "fp_approval" || policy != "off" || !alone {
		t.Fatalf("audit: rule=%s policy=%s decided_alone=%v", rule, policy, alone)
	}

	acc := h.newFinding(org, "critical")
	if got := requestAcceptance(h, admin, acc); got.Status != "approved" || !got.SinglePerson || got.ExpiresAt == nil {
		t.Fatalf("default level, critical acceptance: %+v", got)
	}

	// Floors: no findings:approve, or the asset's owner: a second person.
	if status, _, _ := requestFP(h, writer, h.newFinding(org, "low")); status != "pending" {
		t.Fatalf("a member without findings:approve decided alone: %s", status)
	}
	assetID := uuid.NewString()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'default-owned.example', 'domain')`, assetID, org)
	h.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type, assignment_source) VALUES ($1, $2, 'primary', 'manual')`, assetID, admin.id)
	owned := h.newFinding(org, "low")
	h.exec(`UPDATE findings SET asset_id = $2 WHERE id = $1`, owned, assetID)
	if status, _, _ := requestFP(h, admin, owned); status != "pending" {
		t.Fatalf("the asset's owner decided alone: %s", status)
	}

	// A saved "Always" is kept.
	if status, _, _ := requestFP(h, savedAdmin, h.newFinding(saved, "low")); status != "pending" {
		t.Fatalf("saved all: %s", status)
	}
	if got := requestAcceptance(h, savedAdmin, h.newFinding(saved, "low")); got.Status != "pending" {
		t.Fatalf("saved all acceptance: %+v", got)
	}
}
