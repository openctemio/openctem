package finding

// A person settling a pending request their own AI application filed for them
// (server/docs/architecture/mcp-authorization.md, "Deciding through a
// connection").
//
// Threat model: a request an AI application files waits for another person,
// because the text it read is untrusted. Where the organization lets one
// person decide the finding, that person could make the same decision
// themselves, so they may settle their own pending request on the web. Where
// the organization asks for a second person, they cannot. The level and the
// finding's facts are read again when the decision is written.

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// OwnDecision is how a person may settle a pending request their own AI
// application filed.
type OwnDecision string

const (
	// OwnDecisionNone: not theirs to settle.
	OwnDecisionNone OwnDecision = ""
	// OwnDecisionApprove: they approve it, as their own decision.
	OwnDecisionApprove OwnDecision = "approve"
	// OwnDecisionSelfApprove: the sole member's accepted risk, which takes
	// their own approval path (SelfApproveSolo).
	OwnDecisionSelfApprove OwnDecision = "self_approve"
)

// OwnDecisionFor answers how userID may settle the request a. The caller has
// checked that userID is a signed-in person who holds findings:approve. A
// request of another person, another tenant, a group or a finding the caller
// cannot see is none.
func (s *VulnerabilityService) OwnDecisionFor(ctx context.Context, tenantID, userID shared.ID, a *vulnerability.Approval) (OwnDecision, error) {
	if a == nil || !a.IsPending() || a.BatchID != nil || a.TenantID != tenantID || !a.IsOwnAIRequestOf(userID) {
		return OwnDecisionNone, nil
	}
	f, err := s.findingRepo.GetByID(ctx, tenantID, a.FindingID)
	if err != nil {
		return OwnDecisionNone, err
	}
	if err := s.assertMayWorkOn(ctx, tenantID, f); err != nil {
		return OwnDecisionNone, err
	}
	d, _, err := s.ownDecisionOf(ctx, a, f, userID)
	return d, err
}

// ownDecisionOf evaluates a request of user's own AI application as their own
// request made now.
func (s *VulnerabilityService) ownDecisionOf(ctx context.Context, a *vulnerability.Approval, f *vulnerability.Finding,
	user shared.ID,
) (OwnDecision, policyEvaluation, error) {
	var none policyEvaluation
	status := vulnerability.FindingStatus(a.RequestedStatus)
	kind, ok := kindOfStatus(status)
	if !ok || isPentest(f) || !a.IsOwnAIRequestOf(user) {
		return OwnDecisionNone, none, nil
	}
	ev, err := s.evaluateFindingRequest(ctx, f, kind, user, false, true, user)
	if err != nil {
		return OwnDecisionNone, none, err
	}
	if !ev.result.SinglePerson() {
		return OwnDecisionNone, ev, nil
	}
	if status == vulnerability.FindingStatusAccepted && s.requesterIsSoleMember(ctx, f.TenantID(), user) {
		return OwnDecisionSelfApprove, ev, nil
	}
	return OwnDecisionApprove, ev, nil
}

// approveOwnPending applies a as the decision of by, the person whose AI
// application filed it, when they may approve it. Otherwise it changes
// nothing and answers false: the request is decided like any other.
func (s *VulnerabilityService) approveOwnPending(ctx context.Context, a *vulnerability.Approval, f *vulnerability.Finding,
	by shared.ID, now time.Time,
) (bool, error) {
	if !a.IsPending() {
		return false, nil
	}
	decision, ev, err := s.ownDecisionOf(ctx, a, f, by)
	if err != nil || decision != OwnDecisionApprove {
		return false, err
	}
	status := vulnerability.FindingStatus(a.RequestedStatus)
	// The same end rule as a second person's approval.
	if status == vulnerability.FindingStatusAccepted {
		if a.ExpiresAt == nil {
			a.ExpiresAt, _ = vulnerability.AcceptanceEndWithin(nil, now, ev.result.MaxAcceptance, "")
		} else if a.ExpiresAt.After(now.Add(ev.result.MaxAcceptance)) {
			return false, fmt.Errorf("%w: the requested acceptance end is past the %d-day cap of the finding now; request again with an earlier end",
				shared.ErrValidation, int(ev.result.MaxAcceptance/(24*time.Hour)))
		}
	}
	if ev.result.StepUp {
		if err := s.requireApproverStepUp(ctx, by); err != nil {
			return false, err
		}
	}
	level := ev.org.fpLevel
	if status == vulnerability.FindingStatusAccepted {
		level = ev.org.acceptLevel
	}
	if err := a.ApproveSinglePerson(by); err != nil {
		return false, err
	}
	a.DecidedAloneLevel = level
	a.DecisionFacts = factsJSON(ev.facts)
	a.Version++
	changes := map[string]any{
		secondLookApprovalKey:      a.ID.String(),
		activityRequestedStatusKey: a.RequestedStatus,
		activityClosureReasonKey:   a.ClosureReason.String(),
		activityApprovedByKey:      by.String(),
		activitySinglePersonKey:    true,
		activityRequestedViaKey:    a.RequestedVia,
	}
	if a.ExpiresAt != nil {
		changes["acceptance_end"] = a.ExpiresAt.UTC().Format(time.RFC3339)
	}
	entry, err := vulnerability.NewFindingActivity(a.TenantID, a.FindingID, vulnerability.ActivityApprovalApproved,
		&by, vulnerability.ActorTypeUser, changes, vulnerability.SourceAPI, nil)
	if err != nil {
		return false, fmt.Errorf("failed to build approval activity: %w", err)
	}
	if err := s.approvalRepo.ApproveAndApply(ctx, a, entry); err != nil {
		return false, err
	}
	if status == vulnerability.FindingStatusFalsePositive {
		s.secondLook(ctx, a, FPPolicyDecision{Level: level, SinglePerson: true, SecondLookPercent: ev.org.secondLookPercent})
	}
	return true, nil
}
