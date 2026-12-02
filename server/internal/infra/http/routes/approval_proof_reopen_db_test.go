package routes

// Proof contradicts a false positive, whoever decided it
// (server/docs/architecture/finding-status-lifecycle.md, "Proof reopens a
// false positive"): a re-check or an exploit validation reproduced it, or its
// secret is live. By default the finding is open again (confirmed), audited
// as made by the system, and the requester and approvers are told; an
// organization that chose on_proof flag gets a review flag instead. Any other
// change to a two-person false positive flags it. Each organization's policy
// and rows stay its own.

import (
	"context"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
)

// dualFP marks findingID a false positive approved by two people and returns
// the request id.
func (h *approvalPolicyHarness) dualFP(requester, approver policyUser, findingID string) string {
	h.t.Helper()
	status, single, id := requestFP(h.findingApprovalHarness, requester, findingID)
	if status != "pending" || single {
		h.t.Fatalf("two-person false positive request: %s single=%v", status, single)
	}
	h.approve(approver, id, http.StatusOK)
	if st := findingStatusOf(h.findingApprovalHarness, findingID); st != "false_positive" {
		h.t.Fatalf("false positive not applied: %s", st)
	}
	return id
}

func TestMaterialChange_ProofReopensEveryFalsePositive_DB(t *testing.T) {
	h := newApprovalPolicyHarness(t)
	org, flagOrg := h.tenantWithFindings(), h.tenantWithFindings()
	t.Cleanup(func() {
		for _, id := range []string{org, flagOrg} {
			_, _ = h.db.ExecContext(context.Background(), `DELETE FROM finding_decision_reviews WHERE tenant_id = $1`, id)
		}
	})
	requester, approver := h.member(org, "admin"), h.member(org, "admin")
	fRequester, fApprover := h.member(flagOrg, "admin"), h.member(flagOrg, "admin")
	setFPLevel(h.findingApprovalHarness, flagOrg, `{"policy":{"on_material_change":{"on_proof":"flag"}}}`)
	n := &recordingNotifier{}
	ctl := h.materialController(n)

	// 1. A two-person false positive, then a re-check reproduces it.
	retested, _ := h.findingOnAsset(org, "low")
	retestedApproval := h.dualFP(requester, approver, retested)
	// 2. A two-person false positive on a secret that was not live.
	secret, _ := h.findingOnAsset(org, "low")
	h.exec(`UPDATE findings SET finding_type = 'secret', secret_valid = false WHERE id = $1`, secret)
	h.dualFP(requester, approver, secret)
	// 3. A two-person false positive that only became riskier (EPSS).
	kev, _ := h.findingOnAsset(org, "low")
	h.dualFP(requester, approver, kev)
	// 4. The same proof in the organization that chose to flag.
	flagged, _ := h.findingOnAsset(flagOrg, "low")
	h.dualFP(fRequester, fApprover, flagged)

	// First run: every decision gets its baseline (the secret's live state
	// included), nothing else.
	h.reconcile(ctl)
	if len(n.got) != 0 {
		t.Fatalf("first run acted: %+v", n.got)
	}
	if c := h.countRows(`SELECT COUNT(*) FROM finding_status_approvals WHERE finding_id = $1 AND status = 'approved'
		AND facts_baseline->>'secret_live' = 'false'`, secret); c != 1 {
		t.Fatal("the secret's live state is not in its baseline")
	}

	h.exec(`UPDATE findings SET validation_outcome = 'reproducible' WHERE id = ANY($1::uuid[])`, "{"+retested+","+flagged+"}")
	h.exec(`UPDATE findings SET secret_valid = true WHERE id = $1`, secret)
	h.exec(`UPDATE findings SET epss_score = 0.9 WHERE id = $1`, kev)
	h.reconcile(ctl)

	for _, f := range []string{retested, secret} {
		if st := findingStatusOf(h.findingApprovalHarness, f); st != "confirmed" {
			t.Fatalf("two-person false positive with proof: %s, want confirmed", st)
		}
		if c := h.countRows(`SELECT COUNT(*) FROM finding_activities WHERE finding_id = $1 AND activity_type = 'status_changed'
			AND changes->>'reason' = 'proof_contradicts'`, f); c != 1 {
			t.Fatal("the withdrawal is not on the timeline")
		}
		if c := h.countRows(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding_approval.proof_revoked'
			AND resource_id = $2 AND metadata->>'provenance' = 'system'`, org, f); c != 1 {
			t.Fatal("the withdrawal is not audited as a system action")
		}
		if n.action(f) != approvalpolicy.ActionRevoke {
			t.Fatalf("notification: %q", n.action(f))
		}
	}
	if c := h.countRows(`SELECT COUNT(*) FROM finding_status_approvals WHERE id = $1 AND status = 'expired'`, retestedApproval); c != 1 {
		t.Fatal("the withdrawn decision is not marked expired")
	}
	for _, c := range n.got {
		if c.finding.String() != retested {
			continue
		}
		if len(c.recipients) < 2 || c.recipients[0].String() != requester.id || c.recipients[1].String() != approver.id {
			t.Fatalf("recipients: %v, want the requester and the approver", c.recipients)
		}
	}

	if st := findingStatusOf(h.findingApprovalHarness, kev); st != "false_positive" {
		t.Fatalf("EPSS rise on a two-person false positive: %s, want it to stand", st)
	}
	if c := h.countRows(`SELECT COUNT(*) FROM finding_decision_reviews WHERE finding_id = $1 AND reason = 'material_change' AND cleared_at IS NULL`, kev); c != 1 {
		t.Fatal("the two-person false positive that became riskier is not flagged")
	}

	if st := findingStatusOf(h.findingApprovalHarness, flagged); st != "false_positive" {
		t.Fatalf("on_proof flag: %s, want the decision to stand", st)
	}
	if c := h.countRows(`SELECT COUNT(*) FROM finding_decision_reviews WHERE tenant_id = $1 AND finding_id = $2
		AND reason = 'proof_contradicts' AND cleared_at IS NULL`, flagOrg, flagged); c != 1 {
		t.Fatal("on_proof flag: no review flag")
	}
	if n.action(flagged) != approvalpolicy.ActionFlag {
		t.Fatalf("on_proof flag notification: %q", n.action(flagged))
	}
	// Each organization's rows stay its own.
	if c := h.countRows(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding_approval.proof_revoked'`, flagOrg); c != 0 {
		t.Fatal("the flag organization has a withdrawal")
	}
	if c := h.countRows(`SELECT COUNT(*) FROM finding_decision_reviews WHERE tenant_id = $1 AND reason = 'proof_contradicts'`, org); c != 0 {
		t.Fatal("the reopen organization has a proof flag")
	}
}
