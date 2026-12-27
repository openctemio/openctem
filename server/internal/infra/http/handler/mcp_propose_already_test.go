package handler

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestPropose_AlreadyFalsePositiveIsAnAnswer(t *testing.T) {
	h, _, req := newProposeHandler(t, makeScannerFinding(t))
	req.err = vulnerability.ErrAlreadyFalsePositive
	text, isErr := proposeCall(t, h, true, proposePerms, proposeFPArgs)
	if isErr || !strings.Contains(text, `"status":"already_so"`) || strings.Contains(text, "approval_id") {
		t.Fatalf("%v %s", isErr, text)
	}
}

type requestMoves struct{ *fakeFindingReader }

func (requestMoves) ListFindingTransitions(context.Context, string, string, string, finding.TransitionPermissions) ([]findinglifecycle.Decision, vulnerability.FindingStatus, error) {
	move := func(to vulnerability.FindingStatus, mode vulnerability.TransitionMode) findinglifecycle.Decision {
		return findinglifecycle.Decision{TransitionDecision: vulnerability.TransitionDecision{To: to, Allowed: true, Mode: mode}}
	}
	return []findinglifecycle.Decision{move(vulnerability.FindingStatusFalsePositive, vulnerability.TransitionRequest),
		move(vulnerability.FindingStatusInProgress, vulnerability.TransitionDirect)}, vulnerability.FindingStatusConfirmed, nil
}

type fakePending struct {
	mcpApprovalReader
	list []*vulnerability.Approval
}

func (f fakePending) ListFindingApprovals(context.Context, string, string) ([]*vulnerability.Approval, error) {
	return f.list, nil
}

// While a request waits, no second one is possible, and the list says so. Who
// asked is said only when it is the caller.
func TestTransitions_SayThatARequestIsPending(t *testing.T) {
	h, reader, _ := newProposeHandler(t, makeScannerFinding(t))
	h.findings = requestMoves{reader}
	ask := func(by string) string {
		a := vulnerability.NewApproval(shared.MustIDFromString(wtTenant), shared.MustIDFromString(wtFinding), shared.MustIDFromString(by), "accepted", "why", nil)
		h.work.Approvals = fakePending{list: []*vulnerability.Approval{a}}
		text, isErr := callTool(t, h, wtUser, []string{"findings:read", "findings:write"}, "list_finding_transitions", `{"finding_id":"`+wtFinding+`"}`)
		if isErr || !strings.Contains(text, a.ID.String()) || strings.Contains(text, by) {
			t.Fatalf("%v %s", isErr, text)
		}
		return text
	}
	text := ask(wtUser)
	if !strings.Contains(text, `"requested_by_me":true`) || strings.Count(text, `"request_pending"`) != 1 || strings.Count(text, `"allowed":true`) != 1 {
		t.Errorf("the pending request does not stop the second one, or stops a direct move: %s", text)
	}
	if text := ask(shared.NewID().String()); !strings.Contains(text, `"requested_by_me":false`) {
		t.Errorf("%s", text)
	}
}
