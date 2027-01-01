package finding

// My Work's approval queues: the requests waiting for the caller's decision
// and the ones they made, each row with the facts of its finding now and
// what changed since the request (research 229 §8.5).

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ApprovalQueueInput selects one personal queue page.
type ApprovalQueueInput struct {
	TenantID string
	// CallerID is the person whose queue it is (the authenticated user).
	CallerID string
	Queue    string
	// Status narrows the page (empty: every status; review is pending only).
	Status  string
	Page    int
	PerPage int
	// CanApprove: the caller holds findings:approve.
	CanApprove bool
	// Via is a parsed via filter (vialabel.ParseFilter).
	Via string
}

// ListApprovalQueue lists one personal queue of the caller, in their data
// scope and pentest visibility like every approval list. The page carries
// the pending count of both queues.
func (s *VulnerabilityService) ListApprovalQueue(ctx context.Context, in ApprovalQueueInput) (vulnerability.ApprovalPage, error) {
	q, ok := vulnerability.ParseApprovalQueue(in.Queue)
	if !ok {
		return vulnerability.ApprovalPage{}, fmt.Errorf("%w: invalid approval queue %q", shared.ErrValidation, in.Queue)
	}
	caller, err := shared.IDFromString(in.CallerID)
	if err != nil {
		// An API key or a platform caller has no personal queue.
		return vulnerability.ApprovalPage{}, fmt.Errorf("%w: a personal queue needs a signed-in person", shared.ErrValidation)
	}
	filter := vulnerability.ApprovalFilter{Queue: q, CallerID: &caller, CallerCanApprove: in.CanApprove, Via: in.Via}
	tid, err := shared.IDFromString(in.TenantID)
	if err != nil {
		return vulnerability.ApprovalPage{}, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if err := s.applyApprovalPolicy(ctx, tid, &filter); err != nil {
		return vulnerability.ApprovalPage{}, err
	}
	page, err := s.listApprovals(ctx, in.TenantID, in.Status, in.Page, in.PerPage, filter)
	if err != nil || q != vulnerability.ApprovalQueueReview {
		return page, err
	}
	n, err := s.CountApprovalsToDecide(ctx, in.TenantID, in.CallerID, in.CanApprove)
	if err != nil {
		return vulnerability.ApprovalPage{}, err
	}
	page.ToDecide = &n
	return page, nil
}

// GetApprovalWithScope returns one request and its finding, read as the
// caller (GetFindingWithScope). A request whose finding they may not read, or
// of another tenant, is shared.ErrNotFound.
func (s *VulnerabilityService) GetApprovalWithScope(ctx context.Context, tenantID, approvalID, actingUserID string, isAdmin bool) (*vulnerability.Approval, *vulnerability.Finding, error) {
	if s.approvalRepo == nil {
		return nil, nil, fmt.Errorf("%w: approval workflow not configured", shared.ErrValidation)
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	aid, err := shared.IDFromString(approvalID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid approval id", shared.ErrValidation)
	}
	a, err := s.approvalRepo.GetByTenantAndID(ctx, tid, aid)
	if err != nil {
		return nil, nil, err
	}
	f, err := s.GetFindingWithScope(ctx, tenantID, a.FindingID.String(), actingUserID, isAdmin)
	if err != nil {
		return nil, nil, err
	}
	return a, f, nil
}

// approvalQueueCounter counts both personal queues with one statement
// (*postgres.FindingApprovalRepository).
type approvalQueueCounter interface {
	CountQueues(ctx context.Context, tenantID shared.ID, filter vulnerability.ApprovalFilter, scope *shared.DataScope) (map[vulnerability.ApprovalQueue]int64, error)
}

// CountApprovalQueues counts the pending requests of the caller's personal
// queues (review, requested): the queue_counts of ListApprovalQueue, under
// the same tenant, data scope and pentest visibility, without reading a
// page. in.Queue, Status and paging are ignored. Review is 0 without
// in.CanApprove.
func (s *VulnerabilityService) CountApprovalQueues(ctx context.Context, in ApprovalQueueInput) (map[vulnerability.ApprovalQueue]int64, error) {
	r, ok := s.approvalRepo.(approvalQueueCounter)
	if !ok {
		return nil, fmt.Errorf("%w: approval workflow not configured", shared.ErrValidation)
	}
	tid, err := shared.IDFromString(in.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	caller, err := shared.IDFromString(in.CallerID)
	if err != nil {
		// An API key or a platform caller has no personal queue.
		return nil, fmt.Errorf("%w: a personal queue needs a signed-in person", shared.ErrValidation)
	}
	filter := vulnerability.ApprovalFilter{CallerID: &caller, CallerCanApprove: in.CanApprove}
	if err := s.applyApprovalPolicy(ctx, tid, &filter); err != nil {
		return nil, err
	}
	scope, err := s.approvalViewer(ctx, tid, &filter)
	if err != nil {
		return nil, err
	}
	return r.CountQueues(ctx, tid, filter, scope)
}

// ApprovalFindingFacts are the facts of an approval's finding now, for a
// queue row: what the approver weighs at a glance.
type ApprovalFindingFacts struct {
	Facts     approvalpolicy.Facts
	AssetName string
}

// approvalFindingFactsReader reads them for many findings in one
// tenant-scoped query (*postgres.FindingApprovalRepository).
type approvalFindingFactsReader interface {
	ApprovalFindingFacts(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (map[shared.ID]ApprovalFindingFacts, error)
}

// ApprovalRowFacts is one queue row's finding facts and the class reasons
// that hold now but did not when the request was made.
type ApprovalRowFacts struct {
	Finding ApprovalFindingFacts
	// ChangedSinceRequest lists approval-policy class reasons (kev,
	// severity_critical, exploit_validated, ...) true now and not at
	// request time, in a stable order. Nil for a request made before the
	// policy kept its evaluation, and for a decided request.
	ChangedSinceRequest []string
}

// ApprovalQueueFacts returns, by approval id, the finding facts of each
// approval on a page and what changed since its request. The approvals were
// already filtered to the caller's scope; the read is tenant-scoped too. A
// finding that no longer exists has no entry.
func (s *VulnerabilityService) ApprovalQueueFacts(ctx context.Context, tenantID string, approvals []*vulnerability.Approval) (map[shared.ID]ApprovalRowFacts, error) {
	r, ok := s.approvalRepo.(approvalFindingFactsReader)
	if !ok || len(approvals) == 0 {
		return nil, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	ids := make([]shared.ID, 0, len(approvals))
	for _, a := range approvals {
		ids = append(ids, a.FindingID)
	}
	facts, err := r.ApprovalFindingFacts(ctx, tid, ids)
	if err != nil {
		return nil, err
	}
	threshold := approvalpolicy.PlatformEPSSThreshold
	if op, err := s.orgApprovalPolicy(ctx, tid); err == nil {
		threshold = op.policy.EPSS()
	}
	out := make(map[shared.ID]ApprovalRowFacts, len(approvals))
	for _, a := range approvals {
		f, ok := facts[a.FindingID]
		if !ok {
			continue
		}
		row := ApprovalRowFacts{Finding: f}
		if a.IsPending() {
			row.ChangedSinceRequest = changedSinceRequest(a, f.Facts, threshold)
		}
		out[a.ID] = row
	}
	return out, nil
}

// changedSinceRequest is the class reasons of the finding now that the
// request-time evaluation did not have. Only the fact reasons are compared
// (severity, priority, KEV, EPSS, validated exploit, asset exposure); the
// policy's own reasons (tier floors, levels) are not finding changes.
func changedSinceRequest(a *vulnerability.Approval, now approvalpolicy.Facts, epssThreshold float64) []string {
	if len(a.PolicyEval) == 0 {
		return nil
	}
	kind, ok := kindOfStatus(vulnerability.FindingStatus(a.RequestedStatus))
	if !ok {
		return nil
	}
	var then struct {
		Reasons []string `json:"reasons"`
	}
	if err := json.Unmarshal(a.PolicyEval, &then); err != nil {
		return nil
	}
	_, reasons := approvalpolicy.ClassOf(kind, now, epssThreshold)
	var changed []string
	for _, r := range reasons {
		if !slices.Contains(then.Reasons, r) {
			changed = append(changed, r)
		}
	}
	return changed
}

// approvalDecisionCounter counts what waits for one person's decision
// (*postgres.FindingApprovalRepository).
type approvalDecisionCounter interface {
	CountToDecide(ctx context.Context, tenantID shared.ID, filter vulnerability.ApprovalFilter, scope *shared.DataScope, selfApprove bool) (int64, error)
}

// CountApprovalsToDecide is the number of approvals waiting for userID: the
// ones they can decide, by the rules of the decide action. It is 0 without
// the approve permission and for a caller that is not a person.
func (s *VulnerabilityService) CountApprovalsToDecide(ctx context.Context, tenantID, userID string, canApprove bool) (int, error) {
	r, ok := s.approvalRepo.(approvalDecisionCounter)
	if !ok {
		return 0, fmt.Errorf("%w: approval workflow not configured", shared.ErrValidation)
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	caller, parseErr := shared.IDFromString(userID)
	if person := parseErr == nil; !person || !canApprove {
		return 0, nil
	}
	filter := vulnerability.ApprovalFilter{CallerID: &caller, CallerCanApprove: true}
	if err := s.applyApprovalPolicy(ctx, tid, &filter); err != nil {
		return 0, err
	}
	scope, err := s.approvalViewer(ctx, tid, &filter)
	if err != nil {
		return 0, err
	}
	n, err := r.CountToDecide(ctx, tid, filter, scope, s.SelfApprovalAvailable(ctx, tenantID, userID))
	return int(n), err
}

// applyApprovalPolicy sets the parts of the organization's policy that
// narrow a review queue.
func (s *VulnerabilityService) applyApprovalPolicy(ctx context.Context, tid shared.ID, filter *vulnerability.ApprovalFilter) error {
	op, err := s.orgApprovalPolicy(ctx, tid)
	if err != nil {
		return err
	}
	filter.ExcludeAssignee = op.policy.ExcludeAssignee
	return nil
}
