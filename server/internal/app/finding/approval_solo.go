package finding

// The sole member of an organization approving their own finding request
// (server/docs/architecture/finding-status-lifecycle.md, "Approvals").
//
// Threat model: four-eyes stops one stolen session or one careless person
// from hiding a risk. An organization with a single person has nobody else to
// ask, and before this path it could not mark anything a false positive or
// accept any risk. The relaxation is as narrow as possible:
//   - only the requester, only an owner, and only while the organization has
//     exactly one active person (checked in the database at decision time, so
//     inviting a second member closes the path at once);
//   - a fresh code from the owner's authenticator app (a stolen cookie or
//     password alone is not enough; a used code cannot be replayed) and a
//     reason;
//   - an accepted risk only when the organization's risk acceptance level
//     is high_and_above or off (under all it waits for a second member), and
//     it ends much sooner than one another person approved
//     (vulnerability.SoloAcceptanceLimit);
//   - marked self_approved on the request and the timeline, audited at high
//     severity, announced on the organization's channels and emailed to the
//     backup contact when one is configured.
// Nothing is ever approved automatically.

import (
	"context"
	"errors"
	"fmt"
	"html"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SoleOwnerChecker answers whether a user is the only active person of the
// organization and its owner, and when a member was last suspended or
// removed (*postgres.ScopeActorRepository).
type SoleOwnerChecker interface {
	IsSoleActiveOwner(ctx context.Context, tenantID shared.ID, userID string) (bool, error)
	RecentMemberRemoval(ctx context.Context, tenantID shared.ID, window time.Duration) (*time.Time, error)
}

// SoloAfterRemovalWait is how long after a member was suspended or removed
// the sole remaining owner must wait before approving their own request: a
// stolen owner session cannot remove the other approver and self-approve.
const SoloAfterRemovalWait = 7 * 24 * time.Hour

// ApprovalTOTPVerifier checks a fresh authenticator code. It answers
// vulnerability.ErrSoloApprovalNeedsTOTP when the account has no
// authenticator and vulnerability.ErrSoloApprovalBadCode for a wrong or
// reused code.
type ApprovalTOTPVerifier interface {
	VerifyFreshTOTP(ctx context.Context, userID, tenantID, code string) error
}

// ApprovalSettingsReader reads the organization's finding approval settings
// (*tenant.TenantService).
type ApprovalSettingsReader interface {
	GetFindingApprovalSettings(ctx context.Context, tenantID string) (*tenantdom.FindingApprovalSettings, error)
}

// SetSoloApproval wires the sole-member path. Without a checker or a
// verifier, self-approval is refused (fail closed).
func (s *VulnerabilityService) SetSoloApproval(owners SoleOwnerChecker, totp ApprovalTOTPVerifier, settings ApprovalSettingsReader) {
	s.soleOwners, s.approvalTOTP, s.approvalSettings = owners, totp, settings
}

// SetSoloApprovalVerifier replaces the check of the sole member's own
// approval (wired again with the re-verification gate once it exists).
func (s *VulnerabilityService) SetSoloApprovalVerifier(totp ApprovalTOTPVerifier) {
	s.approvalTOTP = totp
}

// SelfApproveInput is a sole member's approval of their own request.
type SelfApproveInput struct {
	TenantID   string
	ApprovalID string
	UserID     string
	Reason     string
	Code       string
}

// SelfApproveResult is the approved request; EndShortened is set when the
// acceptance end asked for was beyond the limit of a self-approval and was
// brought forward to it.
type SelfApproveResult struct {
	Approval     *vulnerability.Approval
	EndShortened bool
}

// SelfApprovalAvailable reports whether userID could approve their own
// pending requests now (the sole active person and an owner). False when the
// path is not wired or the check fails.
func (s *VulnerabilityService) SelfApprovalAvailable(ctx context.Context, tenantID, userID string) bool {
	if s.soleOwners == nil || s.approvalTOTP == nil || userID == "" {
		return false
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return false
	}
	ok, err := s.soleOwners.IsSoleActiveOwner(ctx, tid, userID)
	if err != nil || !ok {
		return false
	}
	removed, err := s.soleOwners.RecentMemberRemoval(ctx, tid, SoloAfterRemovalWait)
	return err == nil && removed == nil
}

// requesterIsSoleMember reports whether userID is the organization's only
// active person and its owner. A failed check answers true, so a risk is
// never accepted alone unseen (fail closed: the request waits); without the
// sole-member path wired there is no such member to tell apart (false).
func (s *VulnerabilityService) requesterIsSoleMember(ctx context.Context, tid, userID shared.ID) bool {
	if s.soleOwners == nil {
		return false
	}
	sole, err := s.soleOwners.IsSoleActiveOwner(ctx, tid, userID.String())
	if err != nil {
		s.logger.Warn("sole member check", "error", logger.SanitizeError(err))
		return true
	}
	return sole
}

// SelfApproveSolo applies the caller's own pending request when they are
// the organization's only active person and its owner, with a fresh
// authenticator code and a reason. The route requires findings:approve.
func (s *VulnerabilityService) SelfApproveSolo(ctx context.Context, in SelfApproveInput) (*SelfApproveResult, error) {
	if s.approvalRepo == nil {
		return nil, fmt.Errorf("%w: approval workflow not configured", shared.ErrValidation)
	}
	tid, err := shared.IDFromString(in.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	aid, err := shared.IDFromString(in.ApprovalID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid approval id", shared.ErrValidation)
	}
	uid, err := shared.IDFromString(in.UserID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid user id", shared.ErrValidation)
	}
	a, err := s.approvalRepo.GetByTenantAndID(ctx, tid, aid)
	if err != nil {
		return nil, err
	}
	if a.BatchID != nil {
		return nil, vulnerability.ErrBatchMember
	}
	if err := s.AssertFindingAccess(ctx, tid, a.FindingID); err != nil {
		return nil, err
	}
	now := time.Now()
	switch {
	case !a.IsPending():
		return nil, fmt.Errorf("%w: approval is not pending", shared.ErrValidation)
	case a.IsOverdue(now):
		return nil, vulnerability.ErrDecisionOverdue
	case a.IsExpired():
		return nil, fmt.Errorf("%w: the requested acceptance end has passed; submit a new request", shared.ErrValidation)
	}
	// A request the caller's AI application filed for them is theirs only
	// where the organization lets one person decide (approval_own_decision.go).
	ownAI := a.IsOwnAIRequestOf(uid)
	if ownAI {
		decision, err := s.OwnDecisionFor(ctx, tid, uid, a)
		if err != nil {
			return nil, err
		}
		ownAI = decision != OwnDecisionNone
	}
	if !ownAI && !a.IsOwnRequestOf(uid) {
		return nil, vulnerability.ErrSoloApprovalNotAllowed
	}
	// An accepted risk under the risk acceptance level "all" is four-eyes:
	// refused before the sole-member check and before any authenticator code
	// is spent.
	acceptAlone, err := s.soloMayAccept(ctx, tid, a)
	if err != nil {
		return nil, err
	}
	if err := s.checkSoleMember(ctx, tid, in.UserID); err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" || len(reason) > vulnerability.MaxSelfApprovalReasonLength {
		return nil, vulnerability.ErrSoloApprovalNeedsReason
	}
	if s.approvalTOTP == nil {
		return nil, vulnerability.ErrSoloApprovalNeedsTOTP
	}
	// No code: the verifier asks for a recent re-verification with any
	// factor instead (research note 549 OD-11).
	if err := s.approvalTOTP.VerifyFreshTOTP(ctx, in.UserID, tid.String(), strings.TrimSpace(in.Code)); err != nil {
		return nil, err
	}

	status := vulnerability.FindingStatus(a.RequestedStatus)
	f, err := s.findingRepo.GetByID(ctx, tid, a.FindingID)
	if err != nil {
		return nil, err
	}
	// The same move rule as a second person's approval: the platform and the
	// organization's lifecycle, with the sole member as the actor.
	cands, err := s.lifecycleCandidates(ctx, tid)
	if err != nil {
		return nil, err
	}
	if err := s.decisionMoveError(ctx, cands, f, uid, a); err != nil {
		return nil, err
	}
	if status == vulnerability.FindingStatusAccepted && a.ExpiresAt == nil {
		// A request made before an end was required: the self-approval limit.
		limit := now.Add(vulnerability.SoloAcceptanceLimit(f))
		a.ExpiresAt = &limit
	}
	selfApprove := a.SelfApprove
	if ownAI {
		selfApprove = a.SelfApproveOwnAI
	}
	if err := selfApprove(uid, reason, acceptAlone); err != nil {
		return nil, err
	}
	shortened := false
	if status == vulnerability.FindingStatusAccepted {
		limit := now.Add(vulnerability.SoloAcceptanceLimit(f))
		if a.ExpiresAt.After(limit) {
			a.ExpiresAt = &limit
			shortened = true
		}
	}
	changes := map[string]any{
		"approval_id":      a.ID.String(),
		"requested_status": a.RequestedStatus,
		"approved_by":      in.UserID,
		"self_approved":    true,
		"reason":           reason,
	}
	if a.ExpiresAt != nil {
		changes["acceptance_end"] = a.ExpiresAt.UTC().Format(time.RFC3339)
	}
	entry, err := vulnerability.NewFindingActivity(tid, a.FindingID, vulnerability.ActivityApprovalApproved,
		&uid, vulnerability.ActorTypeUser, changes, vulnerability.SourceAPI, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build approval activity: %w", err)
	}
	if err := s.approvalRepo.ApproveAndApply(s.ticketSyncCtx(ctx, tid, []*vulnerability.Finding{f}), a, entry); err != nil {
		return nil, err
	}
	s.afterApplied(ctx, tid, in.UserID, []*vulnerability.Finding{f}, status)
	s.announceSelfApproval(ctx, a, channelName(f), channelNote(f, reason, false))
	s.logger.Warn("finding request self-approved by the sole member", "approval_id", a.ID.String())
	return &SelfApproveResult{Approval: a, EndShortened: shortened}, nil
}

// soloMayAccept answers whether the sole member may approve their own
// request a: always for a false positive; for an accepted risk only when the
// organization's risk acceptance level in force is high_and_above or off
// (else vulnerability.ErrSoloApprovalFalsePositiveOnly). Any other status is
// refused.
func (s *VulnerabilityService) soloMayAccept(ctx context.Context, tid shared.ID, a *vulnerability.Approval) (bool, error) {
	return s.soloMayAcceptStatus(ctx, tid, vulnerability.FindingStatus(a.RequestedStatus))
}

// soloMayAcceptStatus is soloMayAccept for a requested status (a request or
// a group exception).
func (s *VulnerabilityService) soloMayAcceptStatus(ctx context.Context, tid shared.ID, status vulnerability.FindingStatus) (bool, error) {
	switch status {
	case vulnerability.FindingStatusFalsePositive:
		return false, nil
	case vulnerability.FindingStatusAccepted:
	default:
		return false, vulnerability.ErrSoloApprovalFalsePositiveOnly
	}
	if s.approvalSettings == nil {
		return false, vulnerability.ErrSoloApprovalFalsePositiveOnly
	}
	settings, err := s.approvalSettings.GetFindingApprovalSettings(ctx, tid.String())
	if err != nil {
		return false, fmt.Errorf("read the organization's approval settings: %w", err)
	}
	if settings == nil || settings.EffectiveAcceptApproval(time.Now()) == tenantdom.FPApprovalAll {
		return false, vulnerability.ErrSoloApprovalFalsePositiveOnly
	}
	return true, nil
}

// announceSelfApproval puts the self-approval on the organization's
// channels and emails the backup contact (best effort; the decision is
// saved and audited already).
func (s *VulnerabilityService) announceSelfApproval(ctx context.Context, a *vulnerability.Approval, findingTitle, reason string) {
	s.announceSolo(ctx, a.TenantID, a.ID, "approval", "Finding request approved by its own requester (no other member)",
		approvalSummary(a, findingTitle), reason)
}

// announceSelfApprovedBatch is announceSelfApproval for a group exception:
// the count of findings it applied and its source label, never the note.
func (s *VulnerabilityService) announceSelfApprovedBatch(ctx context.Context, b *vulnerability.ApprovalBatch, applied int, reason string) {
	summary := fmt.Sprintf("%s for %d finding(s)", statusLabel(string(b.RequestedStatus)), applied)
	label := b.SourceLabel
	if label == "" {
		label = b.SourceTitle
	}
	if l := oneLineTitle(label); l != "" {
		summary += " (" + l + ")"
	}
	s.announceSolo(ctx, b.TenantID, b.ID, "approval_batch", "Group request approved by its own requester (no other member)", summary, reason)
}

// announceSolo puts a sole member's own approval on the organization's
// channels (security alert, high) and emails the backup contact.
func (s *VulnerabilityService) announceSolo(ctx context.Context, tenantID, aggregateID shared.ID, aggregateType, title, summary, reason string) {
	if s.notificationService != nil {
		var agg *uuid.UUID
		if id, err := uuid.Parse(aggregateID.String()); err == nil {
			agg = &id
		}
		if err := s.notificationService.Enqueue(ctx, outbox.EnqueueParams{
			TenantID: tenantID, EventType: string(integration.EventTypeSecurityAlert), AggregateType: aggregateType,
			AggregateID: agg, Title: title, Body: summary, Severity: "high", URL: approvalInboxURL,
		}); err != nil {
			s.logger.Warn("self-approval notice: enqueue", "error", logger.SanitizeError(err))
		}
	}
	if s.approvalSettings == nil || s.approvalMail == nil {
		return
	}
	settings, err := s.approvalSettings.GetFindingApprovalSettings(ctx, tenantID.String())
	if err != nil {
		if !errors.Is(err, shared.ErrNotFound) {
			s.logger.Warn("self-approval notice: settings", "error", logger.SanitizeError(err))
		}
		return
	}
	if settings == nil || settings.BackupContactEmail == "" {
		return
	}
	body := fmt.Sprintf(`<p>You are the backup contact of an organization on OpenCTEM. Its only member approved their own finding request, because nobody else can.</p>
<p>%s</p>
<p>Reason given: %s</p>
<p>This was confirmed with a code from the member's authenticator app and is recorded in the organization's audit log.</p>`,
		html.EscapeString(summary), html.EscapeString(oneLineTitle(reason)))
	s.approvalMail.SendFindingApprovalMail(ctx, tenantID.String(), []string{settings.BackupContactEmail}, "[Findings] "+title, body)
}

// checkSoleMember is the membership rule of a sole member's own approval:
// the only active person and an owner, and no member suspended or removed
// within SoloAfterRemovalWait.
func (s *VulnerabilityService) checkSoleMember(ctx context.Context, tid shared.ID, userID string) error {
	if s.soleOwners == nil {
		return vulnerability.ErrSoloApprovalNotAllowed
	}
	sole, err := s.soleOwners.IsSoleActiveOwner(ctx, tid, userID)
	if err != nil {
		return fmt.Errorf("check the organization's members: %w", err)
	}
	if !sole {
		return vulnerability.ErrSoloApprovalNotAllowed
	}
	removed, err := s.soleOwners.RecentMemberRemoval(ctx, tid, SoloAfterRemovalWait)
	if err != nil {
		return fmt.Errorf("check recent member changes: %w", err)
	}
	if removed != nil {
		return shared.NewDomainError("SELF_APPROVAL_AFTER_MEMBER_REMOVAL",
			fmt.Sprintf("a member was suspended or removed recently; approving your own request is possible again from %s",
				removed.Add(SoloAfterRemovalWait).UTC().Format("2006-01-02 15:04 UTC")), shared.ErrForbidden)
	}
	return nil
}

// SelfApproveBatchInput is a sole member's approval of their own group
// exception.
type SelfApproveBatchInput struct {
	TenantID shared.ID
	BatchID  shared.ID
	UserID   shared.ID
	Reason   string
	Code     string
}

// SelfApproveSoloBatch applies the caller's own pending group exception
// under the same rules as SelfApproveSolo: the requester, the organization's
// only active person and its owner (no member suspended or removed in the
// last SoloAfterRemovalWait), not an AI application's request, the group
// pending and not overdue, every member in the caller's data scope, an
// accepted risk only when the risk acceptance level allows it, a reason and a
// fresh authenticator code. Every pending member is applied in one
// transaction, each marked self-approved with its own timeline entry; an
// accepted risk ends no later than its member's SoloAcceptanceLimit. The route
// requires findings:approve.
func (s *VulnerabilityService) SelfApproveSoloBatch(ctx context.Context, in SelfApproveBatchInput) (*GroupExceptionDecision, error) {
	store, err := s.batches()
	if err != nil {
		return nil, err
	}
	b, findings, acceptAlone, reason, err := s.soloBatchAllowed(ctx, store, in)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	byFinding := make(map[shared.ID]*vulnerability.Finding, len(findings))
	for _, f := range findings {
		byFinding[f.ID()] = f
	}
	accepted := b.RequestedStatus == vulnerability.FindingStatusAccepted
	cands, err := s.lifecycleCandidates(ctx, in.TenantID)
	if err != nil {
		return nil, err
	}
	shortened := 0
	finish := func(a *vulnerability.Approval) (*vulnerability.FindingActivity, bool, error) {
		// Every member is the requester's own request; an AI application's
		// proposal is never decided by the person it acted for.
		if !a.IsOwnRequestOf(in.UserID) {
			return nil, false, vulnerability.ErrSoloApprovalNotAllowed
		}
		f, ok := byFinding[a.FindingID]
		if !ok {
			return nil, false, nil
		}
		if approvalMoveError(ctx, cands, f, in.UserID, b.RequestedStatus) != nil {
			return nil, false, nil
		}
		if accepted {
			limit := now.Add(vulnerability.SoloAcceptanceLimit(f))
			switch {
			case a.ExpiresAt == nil:
				a.ExpiresAt = &limit
			case a.ExpiresAt.After(limit):
				a.ExpiresAt = &limit
				shortened++
			}
			if !a.ExpiresAt.After(now) {
				return nil, false, nil
			}
		}
		if err := a.SelfApprove(in.UserID, reason, acceptAlone); err != nil {
			return nil, false, err
		}
		changes := map[string]any{
			"approval_id": a.ID.String(), "batch_id": b.ID.String(), "requested_status": a.RequestedStatus,
			"approved_by": in.UserID.String(), "self_approved": true, "reason": reason,
		}
		if a.ExpiresAt != nil {
			changes["acceptance_end"] = a.ExpiresAt.UTC().Format(time.RFC3339)
		}
		entry, err := vulnerability.NewFindingActivity(a.TenantID, a.FindingID, vulnerability.ActivityApprovalApproved,
			&in.UserID, vulnerability.ActorTypeUser, changes, vulnerability.SourceAPI, nil)
		return entry, err == nil, err
	}
	rec := SignoffRecord{UserID: in.UserID}
	out, applied, canceled, err := store.SignOffBatch(s.ticketSyncCtx(ctx, in.TenantID, findings), in.TenantID, in.BatchID, in.UserID, rec,
		func([]approvalpolicy.Signoff) (bool, error) { return true, nil }, finish)
	if err != nil {
		return nil, err
	}
	if applied > 0 {
		moved := make([]*vulnerability.Finding, 0, len(findings))
		for _, f := range findings {
			if !slices.Contains(canceled, f.ID()) {
				moved = append(moved, f)
			}
		}
		s.afterApplied(ctx, in.TenantID, in.UserID.String(), moved, b.RequestedStatus)
	}
	s.announceSelfApprovedBatch(ctx, b, applied, reason)
	s.logger.Warn("group request self-approved by the sole member", "batch_id", b.ID.String(), "applied", applied)
	return &GroupExceptionDecision{Batch: out, Applied: applied, Canceled: canceled, Shortened: shortened}, nil
}

// soloBatchAllowed checks every condition of a sole member's own approval of
// a group, in an order that spends the authenticator code last: the group
// (its scope first, so a group the caller cannot see answers like a missing
// one), its state and requester, the risk acceptance level, the membership
// rule, the reason, then the code. It answers the group, its pending member
// findings, whether an accepted risk may be approved alone and the reason.
func (s *VulnerabilityService) soloBatchAllowed(ctx context.Context, store batchStore, in SelfApproveBatchInput) (
	*vulnerability.ApprovalBatch, []*vulnerability.Finding, bool, string, error,
) {
	b, err := store.GetBatch(ctx, in.TenantID, in.BatchID)
	if err != nil {
		return nil, nil, false, "", err
	}
	findings, err := s.batchMembersInScope(ctx, store, b)
	if err != nil {
		return nil, nil, false, "", err
	}
	switch {
	case b.Status != vulnerability.ApprovalStatusPending:
		return nil, nil, false, "", vulnerability.ErrBatchNotPending
	case !b.DecideBy.After(time.Now()):
		return nil, nil, false, "", vulnerability.ErrDecisionOverdue
	case !b.IsOwnRequestOf(in.UserID):
		return nil, nil, false, "", vulnerability.ErrSoloApprovalNotAllowed
	}
	acceptAlone, err := s.soloMayAcceptStatus(ctx, in.TenantID, b.RequestedStatus)
	if err != nil {
		return nil, nil, false, "", err
	}
	if err := s.checkSoleMember(ctx, in.TenantID, in.UserID.String()); err != nil {
		return nil, nil, false, "", err
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" || len(reason) > vulnerability.MaxSelfApprovalReasonLength {
		return nil, nil, false, "", vulnerability.ErrSoloApprovalNeedsReason
	}
	if s.approvalTOTP == nil {
		return nil, nil, false, "", vulnerability.ErrSoloApprovalNeedsTOTP
	}
	// No code: the verifier asks for a recent re-verification with any
	// factor instead (research note 549 OD-11).
	if err := s.approvalTOTP.VerifyFreshTOTP(ctx, in.UserID.String(), in.TenantID.String(), strings.TrimSpace(in.Code)); err != nil {
		return nil, nil, false, "", err
	}
	return b, findings, acceptAlone, reason, nil
}
