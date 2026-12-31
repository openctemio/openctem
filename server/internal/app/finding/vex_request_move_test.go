package finding

import (
	"context"
	"errors"
	"testing"

	lc "github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// listedSchemes is an organization lifecycle that lists its moves: a false
// positive is reached from an untriaged or confirmed finding, not from work in
// progress.
type listedSchemes struct{ t *testing.T }

func (s listedSchemes) Candidates(context.Context, shared.ID) ([]lc.Candidate, error) {
	c, v := lc.Compile(lc.Spec{PersonMoves: lc.PersonMovesListedOnly, Transitions: []lc.TransitionSpec{
		{ID: "triage", Name: "Confirm", From: []string{"status:new"}, To: "status:confirmed"},
		{ID: "start", Name: "Start", From: []string{"status:confirmed"}, To: "status:in_progress"},
		{ID: "claim", Name: "Claim fix", From: []string{"status:in_progress"}, To: "status:fix_applied"},
		{ID: "resolve", Name: "Resolve", From: []string{"status:confirmed", "status:fix_applied"}, To: "status:resolved"},
		{ID: "fp", Name: "Not an issue", From: []string{"status:new", "status:confirmed"}, To: "status:false_positive"},
		{ID: "accept", Name: "Accept", From: []string{"status:confirmed"}, To: "status:accepted"},
		{ID: "back", Name: "Back", From: []string{"status:in_progress"}, To: "status:confirmed"},
		{ID: "reject", Name: "Reject fix", From: []string{"status:fix_applied"}, To: "status:in_progress"},
	}}, nil, lc.Meta{VersionID: shared.NewID(), Version: 1})
	if !v.OK() {
		s.t.Fatalf("spec refused: %+v", v.Errors)
	}
	return []lc.Candidate{{Scheme: c, Default: true}}, nil
}

func findingIn(t *testing.T, tenant shared.ID, path ...vulnerability.FindingStatus) *vulnerability.Finding {
	t.Helper()
	f := mkFinding(t, tenant, vulnerability.FindingSourceDAST)
	for _, st := range path {
		if err := f.TransitionStatus(st, "", nil); err != nil {
			t.Fatalf("to %s: %v", st, err)
		}
	}
	return f
}

// A request a VEX statement made is judged by the moves a VEX statement may
// make: work in progress and a claimed fix can become a false positive. The
// same move asked for by a person, the AI or a ticket is refused as before.
func TestDecisionMove_VEXRequestOnWorkInProgress(t *testing.T) {
	tenant, approver := shared.NewID(), shared.NewID()
	progress := []vulnerability.FindingStatus{vulnerability.FindingStatusConfirmed, vulnerability.FindingStatusInProgress}
	svc := &VulnerabilityService{}
	for _, path := range [][]vulnerability.FindingStatus{progress, append(progress[:2:2], vulnerability.FindingStatusFixApplied)} {
		f := findingIn(t, tenant, path...)
		for actor, allowed := range map[string]bool{
			vulnerability.ApprovalActorVEX: true, vulnerability.ApprovalActorAITriage: false, vulnerability.ApprovalActorTicket: false, "": false,
		} {
			a := vulnerability.NewApproval(tenant, f.ID(), shared.ID{}, string(vulnerability.FindingStatusFalsePositive), "n", nil)
			a.RequestedByActor = actor
			err := svc.decisionMoveError(context.Background(), nil, f, approver, a)
			if allowed && err != nil {
				t.Errorf("%s, actor %q: refused: %v", f.Status(), actor, err)
			}
			if !allowed && !errors.Is(err, shared.ErrValidation) {
				t.Errorf("%s, actor %q: want a refusal, got %v", f.Status(), actor, err)
			}
		}
	}
}

// The mark widens the starting status only: no other target, and no status a
// statement does not act on.
func TestDecisionMove_VEXMarkWidensNothingElse(t *testing.T) {
	tenant := shared.NewID()
	svc := &VulnerabilityService{}
	f := findingIn(t, tenant, vulnerability.FindingStatusConfirmed, vulnerability.FindingStatusInProgress)
	a := vulnerability.NewApproval(tenant, f.ID(), shared.ID{}, string(vulnerability.FindingStatusAccepted), "n", nil)
	a.RequestedByActor = vulnerability.ApprovalActorVEX
	plain := *a
	plain.RequestedByActor = ""
	if got, want := svc.decisionMoveError(context.Background(), nil, f, shared.NewID(), a),
		svc.decisionMoveError(context.Background(), nil, f, shared.NewID(), &plain); (got == nil) != (want == nil) {
		t.Errorf("accepting a risk: with the mark %v, without it %v", got, want)
	}
	for _, from := range vulnerability.AllFindingStatuses() {
		want := from == vulnerability.FindingStatusNew || from == vulnerability.FindingStatusConfirmed ||
			from == vulnerability.FindingStatusInProgress || from == vulnerability.FindingStatusFixApplied
		if got := from.VEXMayRequest(vulnerability.FindingStatusFalsePositive); got != want {
			t.Errorf("a statement may ask from %s: %t, want %t", from, got, want)
		}
	}
}

// The organization's own lifecycle still decides, with its reason.
func TestDecisionMove_VEXRequestFollowsTheOrganizationsLifecycle(t *testing.T) {
	tenant := shared.NewID()
	f := findingIn(t, tenant, vulnerability.FindingStatusConfirmed, vulnerability.FindingStatusInProgress)
	a := vulnerability.NewApproval(tenant, f.ID(), shared.ID{}, string(vulnerability.FindingStatusFalsePositive), "n", nil)
	a.RequestedByActor = vulnerability.ApprovalActorVEX
	cands, _ := listedSchemes{t: t}.Candidates(context.Background(), tenant)
	if err := (&VulnerabilityService{}).decisionMoveError(context.Background(), cands, f, shared.NewID(), a); !errors.Is(err, ErrLifecycleMove) {
		t.Fatalf("want the organization's refusal, got %v", err)
	}
	if !a.IsPending() {
		t.Errorf("the refused request is %s, want pending", a.Status)
	}
}

// A request nobody could approve now is not made: the findings the
// organization's lifecycle keeps out of a false positive are named. A guard on
// the approver's permission does not count, somebody may hold it.
func TestRefusedVEXRequests(t *testing.T) {
	tenant := shared.NewID()
	confirmed := findingIn(t, tenant, vulnerability.FindingStatusConfirmed)
	started := findingIn(t, tenant, vulnerability.FindingStatusConfirmed, vulnerability.FindingStatusInProgress)
	svc := &VulnerabilityService{findingRepo: &soloFindings{byID: map[shared.ID]*vulnerability.Finding{
		confirmed.ID(): confirmed, started.ID(): started,
	}}}
	for name, c := range map[string]struct {
		schemes LifecycleSchemes
		f       *vulnerability.Finding
		refused bool
	}{
		"platform alone":              {stubSchemes{}, started, false},
		"a listed move":               {listedSchemes{t: t}, confirmed, false},
		"no such move":                {listedSchemes{t: t}, started, true},
		"needs the triage permission": {guardedSchemes{t: t}, confirmed, false},
	} {
		f := c.f
		svc.SetLifecycles(c.schemes)
		got, err := svc.RefusedVEXRequests(context.Background(), tenant, []shared.ID{f.ID()})
		if err != nil || got[f.ID()] != c.refused {
			t.Errorf("%s: refused %v (%v), want %t", name, got, err, c.refused)
		}
	}
}
