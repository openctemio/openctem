package finding

// Group-level exceptions (server/docs/rfcs/RFC-111-approval-policy.md §7): one
// request to accept the risk of, or mark false positive, the open findings of
// a remediation task, decided once.
//
// Threat model: a group must not smuggle a high-risk finding past the
// approval it needs alone. The batch takes the highest member tier under the
// organization's levels, the union of every member's exclusions (asset owners
// of any member) and only approvers eligible for every member; each member
// keeps its own acceptance cap (an end past a member's cap is shortened for
// that member and shown in the preview). The caller must have every member in
// their data scope to request, approve or reject.
//
// Decided alone (owner decision 2026-12-17, research note 549 F22): when the
// levels let the requester decide every member alone (a person's session
// holding findings:approve, no member on an asset they own, never automation
// or an AI agent; approvalpolicy.Evaluate), the group is decided alone too:
// the batch is recorded with tier single, decided by its requester, and every
// member is applied at once as a single-person decision (single_person, the
// decided-alone digest and second look include them). As soon as one member
// needs a second person, the whole group waits for one (peer or above) as
// before; an approver may then leave one member out (reject it with a
// reason) while the rest stays pending, and once applied each is an ordinary
// decision with its own expiry and material-change check.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/safetext"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
)

// batchStore stores group exceptions (*postgres.FindingApprovalRepository).
type batchStore interface {
	PendingBatchForSource(ctx context.Context, tenantID shared.ID, sourceType string, sourceID shared.ID) (bool, error)
	PendingFindingIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]bool, error)
	CreateBatch(ctx context.Context, b *vulnerability.ApprovalBatch, members []*vulnerability.Approval) error
	GetBatch(ctx context.Context, tenantID, id shared.ID) (*vulnerability.ApprovalBatch, error)
	ListBatches(ctx context.Context, tenantID shared.ID, status string, source *shared.ID, scope *shared.DataScope, page pagination.Pagination) (pagination.Result[*vulnerability.ApprovalBatch], error)
	BatchMembers(ctx context.Context, tenantID, batchID shared.ID) ([]vulnerability.ApprovalBatchMember, error)
	BatchSignoffs(ctx context.Context, tenantID, batchID shared.ID) ([]approvalpolicy.Signoff, error)
	SignOffBatch(ctx context.Context, tenantID, batchID, signer shared.ID, rec SignoffRecord,
		decide func(prior []approvalpolicy.Signoff) (bool, error),
		finish func(a *vulnerability.Approval) (*vulnerability.FindingActivity, bool, error),
	) (*vulnerability.ApprovalBatch, int, []shared.ID, error)
	CloseBatch(ctx context.Context, tenantID, batchID, actor shared.ID, status vulnerability.ApprovalStatus, reason string) (*vulnerability.ApprovalBatch, error)
	RejectBatchMember(ctx context.Context, tenantID, batchID, findingID, actor shared.ID, reason string) (*vulnerability.ApprovalBatch, shared.ID, error)
}

// ErrGroupExceptionPending: the task already has a pending exception;
// decide or cancel it first.
var ErrGroupExceptionPending = fmt.Errorf("%w: this task already has a pending exception; decide or cancel it first", shared.ErrConflict)

// ErrBatchesUnavailable: group exceptions are not wired.
var ErrBatchesUnavailable = fmt.Errorf("%w: group exceptions are not available", shared.ErrValidation)

func (s *VulnerabilityService) batches() (batchStore, error) {
	b, ok := s.approvalRepo.(batchStore)
	if !ok {
		return nil, ErrBatchesUnavailable
	}
	return b, nil
}

// GroupExceptionInput asks for one exception over a set of findings (the open
// findings of a remediation task).
type GroupExceptionInput struct {
	TenantID   shared.ID
	SourceType string
	SourceID   shared.ID
	// SourceLabel names a source without a title of its own (the CVE ids of
	// a vulnerability selection).
	SourceLabel     string
	FindingIDs      []shared.ID
	RequestedStatus string
	ClosureReason   string
	Justification   string
	ExpiresAt       *time.Time
	RequestedBy     shared.ID
	// CanApprove: the requester holds findings:approve through a person's
	// session; without it the group is never decided alone.
	CanApprove bool
}

// Skip reasons of a member left out of a group exception.
const (
	GroupSkipNotFound       = "not_found"
	GroupSkipCannotMove     = "cannot_move"
	GroupSkipPendingRequest = "pending_request"
	// GroupSkipStillNew: nobody has confirmed the finding yet.
	GroupSkipStillNew = "still_new"
)

// GroupExceptionMember is one finding of a group exception and how it is
// decided.
type GroupExceptionMember struct {
	FindingID shared.ID
	Title     string
	Severity  string
	Tier      string
	RiskClass string
	// End is the member's acceptance end (accepted only): the requested end,
	// or that member's cap when shorter (Shortened).
	End       *time.Time
	Shortened bool
	// Skipped says why the member is left out ("" when included).
	Skipped string
}

// GroupExceptionPreview is what a group exception would be.
type GroupExceptionPreview struct {
	Result   approvalpolicy.Result
	Members  []GroupExceptionMember
	Included int
	Skipped  int
	// DecidedAlone: the levels let the requester decide every member alone;
	// the request applies at once (Result.Tier is single).
	DecidedAlone bool
}

// memberPlan is one included member with its evaluation.
type memberPlan struct {
	f   *vulnerability.Finding
	ev  policyEvaluation
	end *time.Time
}

// planGroupException evaluates every member and the group.
func (s *VulnerabilityService) planGroupException(ctx context.Context, in GroupExceptionInput, store batchStore) (*GroupExceptionPreview, []memberPlan, vulnerability.ClosureReason, error) {
	status := vulnerability.FindingStatus(in.RequestedStatus)
	kind, ok := kindOfStatus(status)
	if !ok {
		return nil, nil, "", fmt.Errorf("%w: requested_status must be accepted or false_positive", shared.ErrValidation)
	}
	reason, err := vulnerability.ParseClosureReason(status, in.ClosureReason)
	if err != nil {
		return nil, nil, "", err
	}
	if reason == "" {
		return nil, nil, "", fmt.Errorf("%w: closure_reason is required: one of %v", shared.ErrValidation, vulnerability.PersonClosureReasons(status))
	}
	if pending, err := store.PendingBatchForSource(ctx, in.TenantID, in.SourceType, in.SourceID); err != nil {
		return nil, nil, "", err
	} else if pending {
		return nil, nil, "", ErrGroupExceptionPending
	}
	if len(in.FindingIDs) == 0 {
		return nil, nil, "", fmt.Errorf("%w: the task has no open finding", shared.ErrValidation)
	}
	if len(in.FindingIDs) > vulnerability.MaxApprovalBatchMembers {
		return nil, nil, "", fmt.Errorf("%w: one exception covers at most %d findings; split the task", shared.ErrValidation, vulnerability.MaxApprovalBatchMembers)
	}
	now := time.Now()
	if status == vulnerability.FindingStatusAccepted {
		if in.ExpiresAt != nil {
			if _, err := vulnerability.DecisionEnd(status, in.ExpiresAt, now); err != nil {
				return nil, nil, "", err
			}
		}
	} else if in.ExpiresAt != nil {
		return nil, nil, "", fmt.Errorf("%w: a false positive takes no end", shared.ErrValidation)
	}
	pending, err := store.PendingFindingIDs(ctx, in.TenantID, in.FindingIDs)
	if err != nil {
		return nil, nil, "", err
	}
	cands, err := s.lifecycleCandidates(ctx, in.TenantID)
	if err != nil {
		return nil, nil, "", err
	}
	preview := &GroupExceptionPreview{}
	plans := make([]memberPlan, 0, len(in.FindingIDs))
	results := make([]approvalpolicy.Result, 0, len(in.FindingIDs))
	var org orgPolicy
	for _, fid := range in.FindingIDs {
		m := GroupExceptionMember{FindingID: fid}
		f, err := s.memoFinding(ctx, in.TenantID, fid)
		if err != nil {
			m.Skipped = GroupSkipNotFound
			preview.Members = append(preview.Members, m)
			continue
		}
		// Every member must be the caller's to decide on (the task route
		// checks the same for restricted members).
		if err := s.assertFindingScope(ctx, f); err != nil {
			return nil, nil, "", err
		}
		m.Title, m.Severity = safetext.RedactSecrets(f.Title()), string(f.Severity())
		switch {
		case approvalMoveError(ctx, cands, f, in.RequestedBy, status) != nil:
			m.Skipped = GroupSkipCannotMove
			if f.Status() == vulnerability.FindingStatusNew {
				m.Skipped = GroupSkipStillNew
			}
		case pending[fid]:
			m.Skipped = GroupSkipPendingRequest
		}
		if m.Skipped != "" {
			preview.Members = append(preview.Members, m)
			continue
		}
		ev, err := s.evaluateFindingRequest(ctx, f, kind, in.RequestedBy, false, in.CanApprove, in.RequestedBy)
		if err != nil {
			return nil, nil, "", err
		}
		org = ev.org
		m.Tier, m.RiskClass = string(ev.result.Tier), string(ev.result.Class)
		var end *time.Time
		if status == vulnerability.FindingStatusAccepted {
			end, m.Shortened = memberEnd(in.ExpiresAt, now, ev.result.MaxAcceptance)
			m.End = end
		}
		plans = append(plans, memberPlan{f: f, ev: ev, end: end})
		results = append(results, ev.result)
		preview.Members = append(preview.Members, m)
	}
	preview.Included = len(plans)
	preview.Skipped = len(preview.Members) - preview.Included
	if preview.Included == 0 {
		stillNew := 0
		for _, m := range preview.Members {
			if m.Skipped == GroupSkipStillNew {
				stillNew++
			}
		}
		if stillNew > 0 {
			return preview, nil, reason, fmt.Errorf("%w: %d finding(s) are still new; confirm them first, then ask", shared.ErrValidation, stillNew)
		}
		return preview, nil, reason, fmt.Errorf("%w: no finding of this task can take this exception", shared.ErrValidation)
	}
	preview.Result = approvalpolicy.Combine(org.policy, org.poolConfigured, results)
	if in.CanApprove && allDecidedAlone(plans) {
		preview.DecidedAlone = true
		preview.Result = decidedAloneResult(preview.Result, plans)
	}
	return preview, plans, reason, nil
}

// allDecidedAlone reports whether the requester may decide every member alone.
func allDecidedAlone(plans []memberPlan) bool {
	for _, p := range plans {
		if !p.ev.result.SinglePerson() {
			return false
		}
	}
	return len(plans) > 0
}

// decidedAloneResult is the group result when every member is decided alone:
// tier single, no approver, the longest note a member asks for.
func decidedAloneResult(res approvalpolicy.Result, plans []memberPlan) approvalpolicy.Result {
	res.Tier, res.Floor, res.Required = approvalpolicy.TierSingle, approvalpolicy.TierSingle, 0
	res.SecurityPool, res.PoolFallback = false, false
	res.Eligible, res.EligiblePool = nil, nil
	res.MinNoteLength = 0
	reasons := res.Reasons[:0:0]
	for _, r := range res.Reasons {
		if r != approvalpolicy.ReasonNoEligibleApprover && r != approvalpolicy.ReasonNotEnoughApprovers && r != approvalpolicy.ReasonPoolFallback {
			reasons = append(reasons, r)
		}
	}
	res.Reasons = reasons
	for _, p := range plans {
		res.MinNoteLength = max(res.MinNoteLength,
			noteRequired(true, p.ev.facts, p.ev.org.policy.EPSS(), p.ev.result.MinNoteLength))
	}
	return res
}

// memberEnd is a member's acceptance end: the requested end (or the 90-day
// default), shortened to the member's cap.
func memberEnd(requested *time.Time, now time.Time, limit time.Duration) (*time.Time, bool) {
	end := now.Add(vulnerability.DefaultAcceptanceDuration)
	if requested != nil {
		end = *requested
	}
	if max := now.Add(limit); end.After(max) {
		return &max, true
	}
	return &end, false
}

// PreviewGroupException answers how a group exception would be decided:
// the group tier, the members with their tier and end, and the members left
// out.
func (s *VulnerabilityService) PreviewGroupException(ctx context.Context, in GroupExceptionInput) (*GroupExceptionPreview, error) {
	store, err := s.batches()
	if err != nil {
		return nil, err
	}
	preview, _, _, err := s.planGroupException(ctx, in, store)
	if err != nil && preview == nil {
		return nil, err
	}
	return preview, err
}

// GroupExceptionResult is a created group exception.
type GroupExceptionResult struct {
	Batch   *vulnerability.ApprovalBatch
	Preview *GroupExceptionPreview
	// DecidedAlone: the requester decided the group alone; Applied members
	// moved at once, Canceled ones could no longer make the move.
	DecidedAlone bool
	Applied      int
	Canceled     []shared.ID
}

// RequestGroupException creates a group exception: one pending batch and a
// pending member request per included finding, in one transaction.
func (s *VulnerabilityService) RequestGroupException(ctx context.Context, in GroupExceptionInput) (*GroupExceptionResult, error) {
	store, err := s.batches()
	if err != nil {
		return nil, err
	}
	preview, plans, reason, err := s.planGroupException(ctx, in, store)
	if err != nil {
		return nil, err
	}
	res := preview.Result
	// A group another person decides always needs a note; one decided alone
	// needs the longest note a member asks for (decidedAloneResult).
	need := res.MinNoteLength
	if !preview.DecidedAlone {
		need = noteRequired(false, approvalpolicy.Facts{}, 0, res.MinNoteLength)
	}
	if noteLength(in.Justification) < need {
		return nil, fmt.Errorf("%w: this exception needs a note of at least %d characters (%s)", shared.ErrValidation, need, strings.ToLower(res.Tier.Label()))
	}
	now := time.Now()
	status := vulnerability.FindingStatus(in.RequestedStatus)
	b := &vulnerability.ApprovalBatch{
		ID: shared.NewID(), TenantID: in.TenantID, SourceType: in.SourceType, SourceID: in.SourceID, SourceLabel: in.SourceLabel,
		RequestedStatus: status, ClosureReason: reason, Justification: strings.TrimSpace(in.Justification),
		RequestedBy: in.RequestedBy, Tier: string(res.Tier), RiskClass: string(res.Class), RequiredApprovals: res.Required,
		PolicyEval: policyEvalJSON(res), Status: vulnerability.ApprovalStatusPending, DecideBy: now.Add(res.DecideWithin),
		MemberCount: len(plans), CreatedAt: now, Version: 1,
	}
	if status == vulnerability.FindingStatusAccepted {
		end := now.Add(vulnerability.DefaultAcceptanceDuration)
		if in.ExpiresAt != nil {
			end = *in.ExpiresAt
		}
		b.ExpiresAt = &end
	}
	members := make([]*vulnerability.Approval, 0, len(plans))
	for _, p := range plans {
		a := vulnerability.NewApproval(in.TenantID, p.f.ID(), in.RequestedBy, in.RequestedStatus, b.Justification, p.end)
		a.ClosureReason = reason
		a.BatchID = &b.ID
		a.Tier, a.RiskClass, a.RequiredApprovals = string(res.Tier), string(p.ev.result.Class), res.Required
		a.PolicyEval = policyEvalJSON(p.ev.result)
		decideBy := b.DecideBy
		a.DecideBy = &decideBy
		members = append(members, a)
	}
	if err := store.CreateBatch(ctx, b, members); err != nil {
		return nil, err
	}
	asked := make([]*vulnerability.Finding, 0, len(plans))
	for _, p := range plans {
		asked = append(asked, p.f)
	}
	s.firstDecision(ctx, in.TenantID, in.RequestedBy.String(), asked)
	if preview.DecidedAlone {
		return s.decideGroupAlone(ctx, store, in, b, plans, preview)
	}
	s.notifyBatchApprovers(ctx, b, res)
	return &GroupExceptionResult{Batch: b, Preview: preview}, nil
}

// decideGroupAlone applies a group the requester may decide alone: the
// batch is signed off by its requester (tier single, no other approval) and
// every member is applied as a single-person decision in one transaction.
// A member whose finding can no longer make the move is canceled; the
// others still apply. The levels and the finding facts are evaluated again
// under the batch's row lock: when a member now needs a second person,
// nothing is written by the requester, the batch is canceled and the group
// is requested again for another person to decide (the tier the policy
// gives now).
func (s *VulnerabilityService) decideGroupAlone(ctx context.Context, store batchStore, in GroupExceptionInput, b *vulnerability.ApprovalBatch,
	plans []memberPlan, preview *GroupExceptionPreview,
) (*GroupExceptionResult, error) {
	requester := b.RequestedBy
	kind, _ := kindOfStatus(b.RequestedStatus)
	byFinding := make(map[shared.ID]memberPlan, len(plans))
	findings := make([]*vulnerability.Finding, 0, len(plans))
	for _, p := range plans {
		byFinding[p.f.ID()] = p
		findings = append(findings, p.f)
	}
	cands, err := s.lifecycleCandidates(ctx, b.TenantID)
	if err != nil {
		return nil, err
	}
	finish := func(a *vulnerability.Approval) (*vulnerability.FindingActivity, bool, error) {
		p, ok := byFinding[a.FindingID]
		if !ok {
			return nil, false, nil
		}
		// A finding that can no longer make the move is canceled, not an error.
		if canMove := approvalMoveError(ctx, cands, p.f, requester, b.RequestedStatus) == nil; !canMove {
			return nil, false, nil
		}
		if kind == approvalpolicy.KindAccepted {
			if p.end == nil || !p.end.After(time.Now()) {
				return nil, false, nil
			}
			a.ExpiresAt = p.end
		}
		a.DecisionFacts = factsJSON(p.ev.facts)
		if err := a.ApproveSinglePerson(requester); err != nil {
			return nil, false, err
		}
		level := p.ev.org.fpLevel
		if kind == approvalpolicy.KindAccepted {
			level = p.ev.org.acceptLevel
		}
		entry, err := vulnerability.NewFindingActivity(a.TenantID, a.FindingID, vulnerability.ActivityApprovalApproved,
			&requester, vulnerability.ActorTypeUser, map[string]any{
				secondLookApprovalKey: a.ID.String(), activityBatchIDKey: b.ID.String(), activityRequestedStatusKey: a.RequestedStatus,
				activityApprovedByKey: requester.String(), activityTierKey: string(approvalpolicy.TierSingle),
				"single_person": true, "level": level,
			}, vulnerability.SourceAPI, nil)
		return entry, err == nil, err
	}
	// Judged again under the row lock: the levels or a member's facts may
	// have changed since the preview.
	decide := func([]approvalpolicy.Signoff) (bool, error) {
		for _, p := range plans {
			ev, err := s.evaluateFindingRequest(ctx, p.f, kind, requester, false, true, requester)
			if err != nil {
				return false, err
			}
			if !ev.result.SinglePerson() {
				return false, errGroupNoLongerAlone
			}
		}
		return true, nil
	}
	out, applied, canceled, err := store.SignOffBatch(s.ticketSyncCtx(ctx, b.TenantID, findings), b.TenantID, b.ID, requester,
		SignoffRecord{UserID: requester}, decide, finish)
	if errors.Is(err, errGroupNoLongerAlone) {
		// Raced with a raised level or a member that became material: a
		// second person decides, as a normal group request.
		if _, cerr := store.CloseBatch(ctx, b.TenantID, b.ID, requester, vulnerability.ApprovalStatusCanceled, ""); cerr != nil {
			return nil, cerr
		}
		in.CanApprove = false
		return s.RequestGroupException(ctx, in)
	}
	if err != nil {
		return nil, err
	}
	moved := make([]*vulnerability.Finding, 0, len(findings))
	for _, f := range findings {
		if !slices.Contains(canceled, f.ID()) {
			moved = append(moved, f)
		}
	}
	if applied > 0 {
		s.afterApplied(ctx, b.TenantID, requester.String(), moved, b.RequestedStatus)
	}
	return &GroupExceptionResult{Batch: out, Preview: preview, DecidedAlone: true, Applied: applied, Canceled: canceled}, nil
}

// Keys of an approval activity decided alone.
const (
	activityApprovedByKey = "approved_by"
	// Keys of a decision's timeline entry.
	activityClosureReasonKey = "closure_reason"
	activitySinglePersonKey  = "single_person"
	activityRequestedViaKey  = "requested_via"
	activityBatchIDKey       = "batch_id"
	activityTierKey          = "tier"
	// activityRequestedStatusKey names the status asked for.
	activityRequestedStatusKey = "requested_status"
)

// errGroupNoLongerAlone: a member of a group the requester was deciding
// alone now needs a second person (internal; the group is requested again).
var errGroupNoLongerAlone = errors.New("group exception: a member now needs a second person")

// notifyBatchApprovers tells the people who may decide a group exception
// (in-app; the task title and the count, never the note).
func (s *VulnerabilityService) notifyBatchApprovers(ctx context.Context, b *vulnerability.ApprovalBatch, res approvalpolicy.Result) {
	if s.approvalInApp == nil {
		return
	}
	title := fmt.Sprintf("Group exception requested: %s for %s", statusLabel(string(b.RequestedStatus)), notifymsg.Counted(b.MemberCount, "finding", "findings"))
	for _, uid := range res.Eligible {
		u := uid
		if err := s.approvalInApp.Notify(ctx, notificationdom.NotificationParams{
			TenantID: b.TenantID, Audience: notificationdom.AudienceUser, AudienceID: &u,
			NotificationType: notificationdom.TypeFindingApproval, Title: title,
			Body: batchRequestBody(res.Tier, res.Required),
			Message: notificationdom.Msg("finding.approval.batch_requested", "status", approvalSubject(statusLabel(string(b.RequestedStatus))),
				"count", b.MemberCount, "tier", notificationdom.Msg("finding.approval.tier."+codeSegment(string(res.Tier))), "required", res.Required),
			Severity: notificationdom.SeverityMedium, ResourceType: "approval_batch", ResourceID: &b.ID, URL: approvalInboxURL,
		}); err != nil {
			s.logger.Warn("group exception: in-app notification", "error", logger.SanitizeError(err))
		}
	}
}

// GroupExceptionDecision is the outcome of an approval of a group exception.
type GroupExceptionDecision struct {
	Batch *vulnerability.ApprovalBatch
	// Applied members; Canceled members whose finding had moved.
	Applied  int
	Canceled []shared.ID
	// Shortened: members whose end was cut to their cap at decision time.
	Shortened int
}

// batchMembersInScope loads the batch's pending members and checks that the
// caller has every one in their data scope.
func (s *VulnerabilityService) batchMembersInScope(ctx context.Context, store batchStore, b *vulnerability.ApprovalBatch) ([]*vulnerability.Finding, error) {
	members, err := store.BatchMembers(ctx, b.TenantID, b.ID)
	if err != nil {
		return nil, err
	}
	if err := s.assertBatchHasMembers(ctx, b.TenantID, members); err != nil {
		return nil, err
	}
	out := make([]*vulnerability.Finding, 0, len(members))
	for _, m := range members {
		if err := s.AssertFindingAccess(ctx, b.TenantID, m.FindingID); err != nil {
			return nil, err
		}
		if m.Status != vulnerability.ApprovalStatusPending {
			continue
		}
		f, err := s.findingRepo.GetByID(ctx, b.TenantID, m.FindingID)
		if err != nil {
			continue // deleted since: the member is canceled at decision
		}
		out = append(out, f)
	}
	return out, nil
}

// assertBatchHasMembers answers "not found" for a group exception without
// members to a caller whose data scope is limited: nothing says that it was
// about assets they see.
func (s *VulnerabilityService) assertBatchHasMembers(ctx context.Context, tenantID shared.ID, members []vulnerability.ApprovalBatchMember) error {
	if len(members) > 0 || s.dataScope == nil {
		return nil
	}
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("failed to resolve data scope: %w", err)
	}
	if scope.Restricted() {
		return fmt.Errorf("%w: group exception not found", shared.ErrNotFound)
	}
	return nil
}

// ApproveGroupException records approver's approval of a group exception
// under the policy evaluated now; the last required approval applies every
// member (each with its own end) in one transaction.
func (s *VulnerabilityService) ApproveGroupException(ctx context.Context, tenantID, batchID, approver shared.ID) (*GroupExceptionDecision, error) {
	store, err := s.batches()
	if err != nil {
		return nil, err
	}
	b, err := store.GetBatch(ctx, tenantID, batchID)
	if err != nil {
		return nil, err
	}
	if b.Status != vulnerability.ApprovalStatusPending {
		return nil, vulnerability.ErrBatchNotPending
	}
	if !b.RequestedBy.IsZero() && b.RequestedBy == approver {
		return nil, vulnerability.ErrSelfApproval
	}
	findings, err := s.batchMembersInScope(ctx, store, b)
	if err != nil {
		return nil, err
	}
	prior, err := store.BatchSignoffs(ctx, tenantID, batchID)
	if err != nil {
		return nil, err
	}
	known := []shared.ID{approver}
	for _, p := range prior {
		known = append(known, p.UserID)
	}
	kind, _ := kindOfStatus(b.RequestedStatus)
	now := time.Now()
	type memberNow struct {
		f     *vulnerability.Finding
		end   *time.Time
		facts approvalpolicy.Facts
	}
	byFinding := map[shared.ID]memberNow{}
	results := make([]approvalpolicy.Result, 0, len(findings))
	var org orgPolicy
	shortened := 0
	for _, f := range findings {
		ev, err := s.evaluateFindingRequest(withWorkGiver(ctx, b.WorkGiver), f, kind, b.RequestedBy, false, false, known...)
		if err != nil {
			return nil, err
		}
		org = ev.org
		results = append(results, ev.result)
		mn := memberNow{f: f, facts: ev.facts}
		if kind == approvalpolicy.KindAccepted {
			end, cut := memberEnd(b.ExpiresAt, now, ev.result.MaxAcceptance)
			if cut {
				shortened++
			}
			mn.end = end
		}
		byFinding[f.ID()] = mn
	}
	res := approvalpolicy.Combine(org.policy, org.poolConfigured, results)
	// The group is never decided below its tier at request time.
	if t := approvalpolicy.Tier(b.Tier); t.IsValid() && t.Rank() > res.Tier.Rank() {
		res.Tier, res.Required = t, t.RequiredApprovals()
		res.SecurityPool, res.StepUp = t.NeedsSecurityPool(), res.StepUp || t.NeedsStepUp()
	}
	if _, err := res.Sign(approver, prior); err != nil {
		return nil, err
	}
	if res.StepUp {
		if err := s.requireApproverStepUp(ctx, approver); err != nil {
			return nil, err
		}
	}
	rec := SignoffRecord{UserID: approver, PoolFallback: res.PoolFallback, StepUp: res.StepUp}
	for _, id := range res.EligiblePool {
		rec.SecurityPool = rec.SecurityPool || id == approver
	}
	cands, err := s.lifecycleCandidates(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	finish := func(a *vulnerability.Approval) (*vulnerability.FindingActivity, bool, error) {
		mn, ok := byFinding[a.FindingID]
		if !ok {
			return nil, false, nil
		}
		// The finding may have moved since: it must still be able to make
		// the move.
		if approvalMoveError(ctx, cands, mn.f, approver, b.RequestedStatus) != nil {
			return nil, false, nil
		}
		if kind == approvalpolicy.KindAccepted {
			if mn.end == nil || !mn.end.After(now) {
				return nil, false, nil
			}
			a.ExpiresAt = mn.end
		}
		a.DecisionFacts = factsJSON(mn.facts)
		if err := a.Approve(approver); err != nil {
			return nil, false, err
		}
		entry, err := vulnerability.NewFindingActivity(a.TenantID, a.FindingID, vulnerability.ActivityApprovalApproved,
			&approver, vulnerability.ActorTypeUser, map[string]any{
				"approval_id": a.ID.String(), "batch_id": b.ID.String(), "requested_status": a.RequestedStatus,
				"approved_by": approver.String(), "tier": string(res.Tier),
			}, vulnerability.SourceAPI, nil)
		return entry, err == nil, err
	}
	out, applied, canceled, err := store.SignOffBatch(s.ticketSyncCtx(ctx, tenantID, findings), tenantID, batchID, approver, rec,
		func(prior []approvalpolicy.Signoff) (bool, error) { return res.Sign(approver, prior) }, finish)
	if err != nil {
		return nil, err
	}
	out.RequiredApprovals = res.Required
	if applied > 0 {
		// Each member the group decision moved gets the status change's
		// side effects, once.
		moved := make([]*vulnerability.Finding, 0, len(findings))
		for _, f := range findings {
			if !slices.Contains(canceled, f.ID()) {
				moved = append(moved, f)
			}
		}
		s.afterApplied(ctx, tenantID, approver.String(), moved, b.RequestedStatus)
	}
	if out.Status == vulnerability.ApprovalStatusApproved {
		if members, err := store.BatchMembers(ctx, tenantID, batchID); err == nil {
			s.notifyBatchRequesterDecided(ctx, tenantID, out, members, approver, decisionApproved)
		}
	}
	return &GroupExceptionDecision{Batch: out, Applied: applied, Canceled: canceled, Shortened: shortened}, nil
}

// RejectGroupException rejects a pending group exception (an approver with
// every member in scope); CancelGroupException cancels it (its requester).
func (s *VulnerabilityService) RejectGroupException(ctx context.Context, tenantID, batchID, by shared.ID, reason string) (*vulnerability.ApprovalBatch, error) {
	if strings.TrimSpace(reason) == "" {
		return nil, fmt.Errorf("%w: a rejection needs a reason", shared.ErrValidation)
	}
	return s.closeGroupException(ctx, tenantID, batchID, by, vulnerability.ApprovalStatusRejected, strings.TrimSpace(reason))
}

// CancelGroupException cancels a pending group exception; only its
// requester may.
func (s *VulnerabilityService) CancelGroupException(ctx context.Context, tenantID, batchID, by shared.ID) (*vulnerability.ApprovalBatch, error) {
	return s.closeGroupException(ctx, tenantID, batchID, by, vulnerability.ApprovalStatusCanceled, "")
}

func (s *VulnerabilityService) closeGroupException(ctx context.Context, tenantID, batchID, by shared.ID, status vulnerability.ApprovalStatus, reason string) (*vulnerability.ApprovalBatch, error) {
	store, err := s.batches()
	if err != nil {
		return nil, err
	}
	b, err := store.GetBatch(ctx, tenantID, batchID)
	if err != nil {
		return nil, err
	}
	if _, err := s.batchMembersInScope(ctx, store, b); err != nil {
		return nil, err
	}
	if status == vulnerability.ApprovalStatusCanceled && (b.RequestedBy.IsZero() || b.RequestedBy != by) {
		return nil, fmt.Errorf("%w: only the requester can cancel a group exception", shared.ErrForbidden)
	}
	closed, err := store.CloseBatch(ctx, tenantID, batchID, by, status, reason)
	if err != nil {
		return nil, err
	}
	if status == vulnerability.ApprovalStatusRejected {
		if members, merr := store.BatchMembers(ctx, tenantID, batchID); merr == nil {
			s.notifyBatchRequesterDecided(ctx, tenantID, closed, members, by, decisionRejected)
		}
	}
	return closed, nil
}

// MaxRejectionReasonLength bounds the reason of a rejection.
const MaxRejectionReasonLength = 2000

// LeaveOutGroupMember rejects one member of a pending group exception with a
// reason ("leave out"); the other members stay pending. The caller must have
// every member in their data scope (as for rejecting the whole group) and
// must not be its requester (four-eyes: the requester cancels the whole group
// instead). When no pending member is left the group closes as rejected.
func (s *VulnerabilityService) LeaveOutGroupMember(ctx context.Context, tenantID, batchID, findingID, by shared.ID, reason string) (*vulnerability.ApprovalBatch, error) {
	store, err := s.batches()
	if err != nil {
		return nil, err
	}
	b, err := store.GetBatch(ctx, tenantID, batchID)
	if err != nil {
		return nil, err
	}
	if _, err := s.batchMembersInScope(ctx, store, b); err != nil {
		return nil, err
	}
	if b.Status != vulnerability.ApprovalStatusPending {
		return nil, vulnerability.ErrBatchNotPending
	}
	if !b.RequestedBy.IsZero() && b.RequestedBy == by {
		return nil, fmt.Errorf("%w; another person decides your group: cancel it to withdraw it", vulnerability.ErrSelfApproval)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, fmt.Errorf("%w: leaving a finding out needs a reason", shared.ErrValidation)
	}
	if len(reason) > MaxRejectionReasonLength {
		return nil, fmt.Errorf("%w: the reason is at most %d characters", shared.ErrValidation, MaxRejectionReasonLength)
	}
	out, _, err := store.RejectBatchMember(ctx, tenantID, batchID, findingID, by, reason)
	if err != nil {
		return nil, err
	}
	s.notifyRequesterDecided(ctx, tenantID, findingID, b.RequestedBy, by, statusLabel(string(b.RequestedStatus)), decisionRejected)
	if out.Status == vulnerability.ApprovalStatusRejected {
		if members, merr := store.BatchMembers(ctx, tenantID, batchID); merr == nil {
			s.notifyBatchRequesterDecided(ctx, tenantID, out, members, by, decisionRejected)
		}
	}
	return out, nil
}

// GetGroupException reads a group exception and its members; the caller
// must have every member in their data scope, and a restricted caller at
// least one.
func (s *VulnerabilityService) GetGroupException(ctx context.Context, tenantID, batchID shared.ID) (*vulnerability.ApprovalBatch, []vulnerability.ApprovalBatchMember, error) {
	store, err := s.batches()
	if err != nil {
		return nil, nil, err
	}
	b, err := store.GetBatch(ctx, tenantID, batchID)
	if err != nil {
		return nil, nil, err
	}
	members, err := store.BatchMembers(ctx, tenantID, batchID)
	if err != nil {
		return nil, nil, err
	}
	if err := s.assertBatchHasMembers(ctx, tenantID, members); err != nil {
		return nil, nil, err
	}
	for _, m := range members {
		if err := s.AssertFindingAccess(ctx, tenantID, m.FindingID); err != nil {
			return nil, nil, err
		}
	}
	return b, members, nil
}

// ListGroupExceptions lists the tenant's group exceptions the caller may see,
// optionally of one source (a remediation task id).
func (s *VulnerabilityService) ListGroupExceptions(ctx context.Context, tenantID shared.ID, status, sourceID string, page pagination.Pagination) (pagination.Result[*vulnerability.ApprovalBatch], error) {
	store, err := s.batches()
	if err != nil {
		return pagination.Result[*vulnerability.ApprovalBatch]{}, err
	}
	if status != "" {
		if _, ok := vulnerability.ParseApprovalStatus(status); !ok {
			return pagination.Result[*vulnerability.ApprovalBatch]{}, fmt.Errorf("%w: invalid status %q", shared.ErrValidation, status)
		}
	}
	var source *shared.ID
	if sourceID != "" {
		id, err := shared.IDFromString(sourceID)
		if err != nil {
			return pagination.Result[*vulnerability.ApprovalBatch]{}, fmt.Errorf("%w: source_id must be an id", shared.ErrValidation)
		}
		source = &id
	}
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return pagination.Result[*vulnerability.ApprovalBatch]{}, fmt.Errorf("failed to resolve data scope: %w", err)
	}
	return store.ListBatches(ctx, tenantID, status, source, scope, page)
}

// batchRequestBody says who decides a group request and how many approvals
// it needs, in plain words: "Peer review, 1 approval needed."
func batchRequestBody(tier approvalpolicy.Tier, required int) string {
	return fmt.Sprintf("%s, %s needed.", tier.Label(), notifymsg.Counted(required, "approval", "approvals"))
}
