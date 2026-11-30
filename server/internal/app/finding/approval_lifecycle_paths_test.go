package finding

import (
	"context"
	"errors"
	"testing"

	lc "github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// guardedSchemes is an organization lifecycle whose move from confirmed to a
// false positive needs findings:triage, which the test callers do not hold.
type guardedSchemes struct{ t *testing.T }

func (s guardedSchemes) Candidates(context.Context, shared.ID) ([]lc.Candidate, error) {
	c, v := lc.Compile(lc.Spec{Transitions: []lc.TransitionSpec{{
		ID: "fp_needs_triage", Name: "False positive (triage only)",
		From: []string{"status:confirmed"}, To: "status:false_positive",
		Guards: []lc.Guard{{Kind: lc.GuardRequirePermission, AnyOf: []string{"findings:triage"}}},
	}}}, nil, lc.Meta{VersionID: shared.NewID(), Version: 1})
	if !v.OK() {
		s.t.Fatalf("spec refused: %+v", v.Errors)
	}
	return []lc.Candidate{{Scheme: c, Default: true}}, nil
}

// applyRecorder counts the approvals applied (the single-request path).
type applyRecorder struct {
	*fakeBatchStore
	applied int
}

func (r *applyRecorder) ApproveAndApply(context.Context, *vulnerability.Approval, *vulnerability.FindingActivity) error {
	r.applied++
	return nil
}

// The organization's lifecycle decides the sole member's own approval of one
// request exactly as it decides a second person's: a move whose guard the
// person does not meet is refused, and nothing is applied.
func TestSelfApproveSolo_OrganizationLifecycleRefusesMove(t *testing.T) {
	fx := newSoloBatchFixture(t, vulnerability.FindingStatusFalsePositive, 1)
	a := vulnerability.NewApproval(fx.tenant, fx.findings[0].ID(), fx.requester,
		string(vulnerability.FindingStatusFalsePositive), "a note", nil)
	fx.store.approvals[a.ID] = a
	rec := &applyRecorder{fakeBatchStore: fx.store}
	fx.svc.approvalRepo = rec
	fx.svc.SetLifecycles(guardedSchemes{t: t})

	_, err := fx.svc.SelfApproveSolo(context.Background(), SelfApproveInput{
		TenantID: fx.tenant.String(), ApprovalID: a.ID.String(), UserID: fx.requester.String(),
		Reason: "one-person company; checked it", Code: "123456",
	})
	if !errors.Is(err, ErrLifecycleMove) {
		t.Fatalf("want the lifecycle refusal, got %v", err)
	}
	if rec.applied != 0 || !a.IsPending() || fx.findings[0].Status() != vulnerability.FindingStatusConfirmed {
		t.Fatalf("a refused move changed something: approval %s, finding %s", a.Status, fx.findings[0].Status())
	}
}

// A group the sole member approves applies no member the organization's
// lifecycle refuses.
func TestSelfApproveSoloBatch_OrganizationLifecycleRefusesMembers(t *testing.T) {
	fx := newSoloBatchFixture(t, vulnerability.FindingStatusFalsePositive, 2)
	fx.svc.SetLifecycles(guardedSchemes{t: t})
	d, err := fx.svc.SelfApproveSoloBatch(context.Background(), fx.in("123456"))
	if err != nil {
		t.Fatalf("self-approve: %v", err)
	}
	if d.Applied != 0 {
		t.Fatalf("applied %d members the lifecycle refuses", d.Applied)
	}
	for _, a := range fx.store.approvals {
		if !a.IsPending() {
			t.Fatalf("member decided: %+v", a)
		}
	}
}

// Without an organization lifecycle the platform alone decides: the group is
// applied as before.
func TestSelfApproveSoloBatch_SystemLifecycleStillApplies(t *testing.T) {
	fx := newSoloBatchFixture(t, vulnerability.FindingStatusFalsePositive, 2)
	fx.svc.SetLifecycles(stubSchemes{})
	d, err := fx.svc.SelfApproveSoloBatch(context.Background(), fx.in("123456"))
	if err != nil {
		t.Fatalf("self-approve: %v", err)
	}
	if d.Applied != 2 {
		t.Fatalf("applied %d of 2", d.Applied)
	}
}
