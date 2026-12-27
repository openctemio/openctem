package approvalpolicy

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A request that waits under a policy that lets one person decide needs one
// other eligible person, who re-authenticates when the organization asks it
// of every approver. Every other tier is unchanged.
func TestResult_ForWaiting(t *testing.T) {
	requester, other := shared.NewID(), shared.NewID()
	req := Request{Kind: KindFalsePositive, RequesterID: requester, RequesterCanApprove: true, FPLevel: FPLevelOff,
		Approvers: []Candidate{{UserID: requester}, {UserID: other}}}
	for _, stepUp := range []bool{false, true} {
		res := Evaluate(Policy{StepUpAllTiers: stepUp}, req)
		if !res.SinglePerson() || res.StepUp {
			t.Fatalf("not a single-person request: %+v", res)
		}
		w := res.ForWaiting()
		if w.Tier != TierPeer || w.Required != 1 || w.StepUp != stepUp {
			t.Fatalf("waiting, step-up for all %v: %+v", stepUp, w)
		}
		if _, err := w.Sign(requester, nil); err == nil {
			t.Fatal("the requester signs their own waiting request")
		}
		if done, err := w.Sign(other, nil); err != nil || !done {
			t.Fatalf("another person cannot decide it: %v %v", done, err)
		}
	}
	// An actor's request asks for one sign-off more, waiting or not.
	req.ActorMade = true
	w := Evaluate(Policy{}, req).ForWaiting()
	if w.Tier != TierPeer || w.Required != 2 {
		t.Fatalf("an actor's waiting request: %+v, want 2 approvals", w)
	}
	if done, err := w.Sign(other, nil); err == nil || done {
		t.Fatalf("one person completes an actor's request: %v %v", done, err)
	}
	req.ActorMade = false
	req.FPLevel = FPLevelAll
	res := Evaluate(Policy{}, req)
	if w := res.ForWaiting(); w.Tier != res.Tier || w.Required != res.Required || w.StepUp != res.StepUp {
		t.Fatalf("a tier above single changed: %+v, want %+v", w, res)
	}
}

// Nobody who changed what a waiting request matches signs it, whatever the
// level says now; a third person does.
func TestResult_ForWaiting_EditedByAnother(t *testing.T) {
	requester, editor, third := shared.NewID(), shared.NewID(), shared.NewID()
	w := Evaluate(Policy{}, Request{Kind: KindFalsePositive, RequesterID: requester, RequesterCanApprove: true, FPLevel: FPLevelOff,
		Editors: []shared.ID{editor}, Approvers: []Candidate{{UserID: requester}, {UserID: editor}, {UserID: third}}}).ForWaiting()
	if w.Tier != TierPeer || w.Required != 1 {
		t.Fatalf("waiting: %+v", w)
	}
	for who, id := range map[string]shared.ID{"requester": requester, "editor": editor} {
		if done, err := w.Sign(id, nil); err == nil || done {
			t.Fatalf("the %s signs it", who)
		}
	}
	if done, err := w.Sign(third, nil); err != nil || !done {
		t.Fatalf("a third person cannot decide it: %v %v", done, err)
	}
}
