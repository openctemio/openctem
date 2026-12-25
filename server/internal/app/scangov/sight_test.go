package scangov

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scangov"
)

const tester = "55555555-5555-5555-5555-555555555555"

// approveAs approves as u, who is also the caller of the request.
func (r *rig) approveAs(id string, req *scangov.Request) (*scangov.Request, error) {
	r.scans.caller = id
	return r.svc.Approve(context.Background(), r.tid, req.ID, "", act(id))
}

func TestApprove_NeedsSightOfEveryTarget(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, scangov.ModeOn, dir{{UserID: owner, Role: "owner"}, {UserID: member, Role: "member"}, {UserID: tester, Role: "member"}})
	r.scans.blind = map[string]bool{member: true}
	sink := &msgSink{}
	r.svc.inApp = sink
	req, err := r.svc.Submit(ctx, r.tid, r.sc.ID, SubmitInput{Justification: "x"}, act(admin))
	if err != nil {
		t.Fatal(err)
	}
	if told := byCode(sink.got, "scan_approval.awaiting_your_approval"); len(told) != 2 || told[0].AudienceID.String() != owner || told[1].AudienceID.String() != tester {
		t.Fatalf("told %+v, want the owner and the member who sees every target", told)
	}
	of, err := r.svc.ApproversOf(ctx, r.tid, []*scangov.Request{req}, member)
	if err != nil || len(of) != 1 || len(of[0].Eligible) != 2 || !of[0].TargetsHidden {
		t.Fatalf("approvers for the member who does not: %+v %v", of, err)
	}
	if _, err := r.approveAs(member, req); !errors.Is(err, scangov.ErrTargetsNotVisible) {
		t.Fatalf("approve without sight: %v", err)
	}
	if got, _ := r.repo.Get(ctx, r.tid, req.ID); got.Status != scangov.StatusPending || len(got.Approvals) != 0 {
		t.Fatalf("a refused approval was saved: %+v", got)
	}

	// Unknown refuses too.
	r.scans.sightErr = errors.New("db down")
	if _, err := r.approveAs(tester, req); err == nil {
		t.Fatal("approved while nobody could tell what the approver sees")
	}
	if _, err := r.svc.ApproversOf(ctx, r.tid, []*scangov.Request{req}, tester); err == nil {
		t.Fatal("approvers answered while the lookup failed")
	}
	r.scans.sightErr = nil

	if got, err := r.approveAs(tester, req); err != nil || got.Status != scangov.StatusApproved {
		t.Fatalf("approve with sight: %+v %v", got, err)
	}
	again, _ := r.svc.Submit(ctx, r.tid, r.sc.ID, SubmitInput{Justification: "x"}, act(admin))
	if again != nil {
		t.Fatal("the approved definition needs no second request")
	}
}

func TestReject_NeedsNoSight(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, scangov.ModeOn, dir{{UserID: owner, Role: "owner"}, {UserID: member, Role: "member"}})
	r.scans.blind = map[string]bool{member: true}
	r.scans.caller = member
	req, _ := r.svc.Submit(ctx, r.tid, r.sc.ID, SubmitInput{Justification: "x"}, act(owner))
	if got, err := r.svc.Reject(ctx, r.tid, req.ID, "too wide", act(member)); err != nil || got.Status != scangov.StatusRejected {
		t.Fatalf("reject: %+v %v", got, err)
	}
}

// An approver who cannot approve does not keep a sole owner from approving
// their own scan.
func TestSelfApproval_CountsOnlyApproversWithSight(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, scangov.ModeOn, dir{{UserID: owner, Role: "owner"}, {UserID: member, Role: "member"}})
	r.scans.caller = owner
	req, _ := r.svc.Submit(ctx, r.tid, r.sc.ID, SubmitInput{Justification: "x"}, act(owner))
	if _, err := r.svc.SelfApprove(ctx, r.tid, req.ID, "alone", "123456", act(owner)); !errors.Is(err, scangov.ErrSelfNotAllowed) {
		t.Fatalf("another approver can decide: %v", err)
	}
	r.scans.blind = map[string]bool{member: true}
	if got, err := r.svc.SelfApprove(ctx, r.tid, req.ID, "alone", "123456", act(owner)); err != nil || got.Status != scangov.StatusApproved {
		t.Fatalf("nobody else can: %+v %v", got, err)
	}
}
