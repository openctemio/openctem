package finding

// Who is told that a finding false-positive or accepted-risk request waits
// for a decision, and reminders (server/docs/architecture/finding-status-lifecycle.md,
// "Approvals").
//
// Threat model: telling approvers changes nobody's power; the second person
// still decides in the app, signed in, with the approve permission and the
// finding in their data scope. What a notification may leak is bounded: only
// members who could approve the request AND see the finding are told (never
// the requester, never a member outside the finding's data scope), and the
// email carries the finding title, the requested status and the dates, never
// the justification (untrusted free text) or evidence. The link only opens
// the inbox; a forwarded email grants nothing.

import (
	"context"
	"errors"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"
	"github.com/openctemio/openctem/server/pkg/safetext"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// FindingApprover is a member who may approve finding status requests
// (owner, admin, or a role carrying findings:approve), with an active account
// and membership.
type FindingApprover struct {
	UserID string
	Name   string
	Email  string
	Owner  bool
}

// FindingApproverDirectory lists the organization's finding approvers
// (*postgres.ScopeActorRepository).
type FindingApproverDirectory interface {
	FindingApprovers(ctx context.Context, tenantID shared.ID) ([]FindingApprover, error)
}

// ApprovalInApp delivers in-app notifications
// (*integration.NotificationService).
type ApprovalInApp interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// FindingApprovalMailer emails approval requests (best effort, asynchronous).
type FindingApprovalMailer interface {
	SendFindingApprovalMail(ctx context.Context, tenantID string, to []string, subject, htmlBody string)
}

// approvalReminderStore records reminders atomically
// (*postgres.FindingApprovalRepository).
type approvalReminderStore interface {
	MarkReminded(ctx context.Context, tenantID, id shared.ID, now time.Time, minInterval time.Duration) (bool, error)
}

// approvalInboxURL is the approvals inbox in the web console.
const approvalInboxURL = "/findings/approvals"

// SetApprovalNotifier wires who is told about a pending request: the
// approver directory, in-app notifications and email. Any of them may be nil
// (that channel is skipped); without a directory nobody is told.
func (s *VulnerabilityService) SetApprovalNotifier(dir FindingApproverDirectory, inApp ApprovalInApp, mail FindingApprovalMailer, webBaseURL string) {
	s.approverDir, s.approvalInApp, s.approvalMail = dir, inApp, mail
	s.webBaseURL = strings.TrimRight(webBaseURL, "/")
}

// eligibleApprovers are the members who may decide the request: they hold
// the approve permission, are not its requester, and may see the finding
// (their data scope and its pentest campaign).
func (s *VulnerabilityService) eligibleApprovers(ctx context.Context, a *vulnerability.Approval) ([]FindingApprover, error) {
	if s.approverDir == nil {
		return nil, nil
	}
	all, err := s.approverDir.FindingApprovers(ctx, a.TenantID)
	if err != nil {
		return nil, fmt.Errorf("list finding approvers: %w", err)
	}
	// The owners of the finding's asset never approve its decisions
	// (approval policy): they are not asked either.
	owners := map[shared.ID]bool{}
	if r, ok := s.approvalRepo.(policyFactsReader); ok {
		if pf, err := r.PolicyFacts(ctx, a.TenantID, a.FindingID); err == nil {
			for _, id := range pf.AssetOwners {
				owners[id] = true
			}
		}
	}
	out := make([]FindingApprover, 0, len(all))
	for _, ap := range all {
		uid, err := shared.IDFromString(ap.UserID)
		if err != nil || (!a.RequestedBy.IsZero() && uid == a.RequestedBy) || owners[uid] {
			continue
		}
		if s.dataScope != nil {
			err := s.dataScope.AssertFindingCampaignForUser(ctx, a.TenantID, uid, a.FindingID)
			if err == nil {
				err = s.dataScope.AssertFindingForUser(ctx, a.TenantID, uid, a.FindingID)
			}
			if err != nil {
				if !errors.Is(err, shared.ErrNotFound) {
					s.logger.Warn("finding approvers: access", "error", logger.SanitizeError(err))
				}
				continue
			}
		}
		out = append(out, ap)
	}
	return out, nil
}

// notifyApprovers tells the eligible approvers that a request waits for
// them: in-app and by email. Best effort (the request is saved already); it
// answers how many approvers it reached.
func (s *VulnerabilityService) notifyApprovers(ctx context.Context, a *vulnerability.Approval, finding findingNotice, reminder bool) int {
	eligible, err := s.eligibleApprovers(ctx, a)
	if err != nil {
		s.logger.Warn("finding approvers: list", "error", logger.SanitizeError(err))
		return 0
	}
	if len(eligible) == 0 {
		return 0
	}
	title := "Finding approval requested: " + statusLabel(a.RequestedStatus)
	if reminder {
		title = "Reminder: " + title
	}
	body := approvalSummary(a, finding.text())
	msg := approvalRequestedMessage(a, finding, reminder)
	emails := make([]string, 0, len(eligible))
	for _, ap := range eligible {
		if ap.Email != "" {
			emails = append(emails, ap.Email)
		}
		if s.approvalInApp == nil {
			continue
		}
		uid, err := shared.IDFromString(ap.UserID)
		if err != nil {
			continue
		}
		fid := a.FindingID
		if err := s.approvalInApp.Notify(ctx, notificationdom.NotificationParams{
			TenantID: a.TenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeFindingApproval, Title: title, Body: body, Message: msg,
			Severity: notificationdom.SeverityMedium, ResourceType: "finding", ResourceID: &fid, URL: approvalInboxURL,
		}); err != nil {
			s.logger.Warn("finding approvers: in-app notification", "error", logger.SanitizeError(err))
		}
	}
	if s.approvalMail != nil && len(emails) > 0 {
		s.approvalMail.SendFindingApprovalMail(ctx, a.TenantID.String(), emails, "[Findings] "+title, s.approvalMailBody(a, finding.text()))
	}
	return len(eligible)
}

// RemindApprovers reminds the eligible approvers of a pending request, at
// most once per vulnerability.ApprovalReminderInterval per request (checked
// atomically in the database). The route requires findings:write; the
// request's finding must be in the caller's data scope. It answers the
// request and how many approvers were reminded.
func (s *VulnerabilityService) RemindApprovers(ctx context.Context, tenantID, approvalID string) (*vulnerability.Approval, int, error) {
	if s.approvalRepo == nil {
		return nil, 0, fmt.Errorf("%w: approval workflow not configured", shared.ErrValidation)
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	aid, err := shared.IDFromString(approvalID)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: invalid approval id", shared.ErrValidation)
	}
	a, err := s.approvalRepo.GetByTenantAndID(ctx, tid, aid)
	if err != nil {
		return nil, 0, err
	}
	if a.BatchID != nil {
		return nil, 0, vulnerability.ErrBatchMember
	}
	if err := s.AssertFindingAccess(ctx, tid, a.FindingID); err != nil {
		return nil, 0, err
	}
	now := time.Now()
	if !a.IsPending() {
		return nil, 0, fmt.Errorf("%w: approval is not pending", shared.ErrValidation)
	}
	if a.IsOverdue(now) {
		return nil, 0, vulnerability.ErrDecisionOverdue
	}
	store, ok := s.approvalRepo.(approvalReminderStore)
	if !ok {
		return nil, 0, fmt.Errorf("%w: reminders are not available", shared.ErrNotImplemented)
	}
	marked, err := store.MarkReminded(ctx, tid, aid, now, vulnerability.ApprovalReminderInterval)
	if err != nil {
		return nil, 0, err
	}
	if !marked {
		return nil, 0, vulnerability.ErrApprovalReminderTooSoon
	}
	return a, s.notifyApprovers(ctx, a, s.findingTitle(ctx, a), true), nil
}

// findingTitle names the request's finding (nothing when it cannot be read;
// the notification still goes out).
func (s *VulnerabilityService) findingTitle(ctx context.Context, a *vulnerability.Approval) findingNotice {
	f, err := s.findingRepo.GetByID(ctx, a.TenantID, a.FindingID)
	if err != nil {
		return findingNotice{}
	}
	return s.noticeTitle(ctx, f)
}

// noticeTitle names f for a notice, "<title> on <target>": the
// asset is read in f's own tenant. Every caller sends it only to people the
// finding's data scope admits (eligibleApprovers, requesterMayHear), so the
// asset name reaches no one who could not open the finding.
func (s *VulnerabilityService) noticeTitle(ctx context.Context, f *vulnerability.Finding) findingNotice {
	return s.noticeTitleMax(ctx, f, vulnerability.MaxDisplayTitleRunes)
}

// noticeTitleMax is noticeTitle capped at maxRunes.
func (s *VulnerabilityService) noticeTitleMax(ctx context.Context, f *vulnerability.Finding, maxRunes int) findingNotice {
	title, target := vulnerability.FindingDisplayTitlePartsMax(f, s.findingAssetName(ctx, f), maxRunes)
	return findingNotice{Title: title, Target: target}
}

// findingNotice names a finding in a notice: its title and where it is
// (vulnerability.DisplayTitlePartsMax), either of them empty when unknown.
// The two are kept apart because the word between them belongs to the
// reader's language: the English line (an e-mail, the stored text of the
// notice) joins them with " on ", and the message the web renders carries
// them as the values of finding.display_title.
type findingNotice struct {
	Title  string
	Target string
}

// text is the English line, "<title> on <target>".
func (n findingNotice) text() string {
	switch {
	case n.Target == "":
		return n.Title
	case n.Title == "":
		return n.Target
	}
	return n.Title + " on " + n.Target
}

// value is what a message carries for the finding: the nested message
// finding.display_title when both parts are known, else the one known part
// as plain text ("" when there is none).
func (n findingNotice) value() any {
	if n.Title == "" || n.Target == "" {
		return n.text()
	}
	return notificationdom.Msg("finding.display_title", "title", n.Title, "target", n.Target)
}

// oneLine bounds both parts for a notification line.
func (n findingNotice) oneLine() findingNotice {
	return findingNotice{Title: oneLineTitle(n.Title), Target: oneLineTitle(n.Target)}
}

// findingAssetName is the name of f's asset, read in f's tenant ("" when it
// cannot be read).
func (s *VulnerabilityService) findingAssetName(ctx context.Context, f *vulnerability.Finding) string {
	if s.assetRepo == nil || f.AssetID().IsZero() {
		return ""
	}
	a, err := s.assetRepo.GetByID(ctx, f.TenantID(), f.AssetID())
	if err != nil {
		return ""
	}
	return a.Name()
}

// statusLabel is a finding status in plain words. Every status has one; an
// unknown value reads as its words, never as the code.
func statusLabel(status string) string {
	switch vulnerability.FindingStatus(status) {
	case vulnerability.FindingStatusNew:
		return "new"
	case vulnerability.FindingStatusConfirmed:
		return "confirmed"
	case vulnerability.FindingStatusInProgress:
		return "in progress"
	case vulnerability.FindingStatusFixApplied:
		return "fix applied"
	case vulnerability.FindingStatusResolved:
		return "resolved"
	case vulnerability.FindingStatusFalsePositive:
		return "false positive"
	case vulnerability.FindingStatusAccepted:
		return "accepted risk"
	case vulnerability.FindingStatusDuplicate:
		return "duplicate"
	case vulnerability.FindingStatusDraft:
		return "draft"
	case vulnerability.FindingStatusInReview:
		return "in review"
	}
	return notifymsg.Words(status)
}

// approvalSummary is the plain-text body of an in-app notification: the
// finding, the requested status and the dates; no justification.
func approvalSummary(a *vulnerability.Approval, findingTitle string) string {
	var b strings.Builder
	if t := oneLineTitle(findingTitle); t != "" {
		b.WriteString(t)
		b.WriteString(": ")
	}
	b.WriteString(statusLabel(a.RequestedStatus))
	if a.ExpiresAt != nil {
		b.WriteString(", until ")
		b.WriteString(a.ExpiresAt.UTC().Format("2006-01-02"))
	}
	if a.DecideBy != nil {
		b.WriteString(". Decide by ")
		b.WriteString(a.DecideBy.UTC().Format("2006-01-02"))
	}
	b.WriteString(".")
	return b.String()
}

// approvalRequestedMessage is the language-neutral form of the notice
// notifyApprovers sends: finding.approval.requested, or
// finding.approval.reminder for a reminder. The optional parts of the body
// (finding prefix, expiry, deadline) are nested messages: a
// finding.approval.part.* message when they apply, an empty value when not.
func approvalRequestedMessage(a *vulnerability.Approval, finding findingNotice, reminder bool) *notificationdom.Message {
	code := "finding.approval.requested"
	if reminder {
		code = "finding.approval.reminder"
	}
	var prefix, expiry, deadline any = "", "", ""
	if n := finding.oneLine(); n.text() != "" {
		prefix = notificationdom.Msg("finding.approval.part.finding", "finding", n.value())
	}
	if a.ExpiresAt != nil {
		expiry = notificationdom.Msg("finding.approval.part.expiry", "expires_at", a.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if a.DecideBy != nil {
		deadline = notificationdom.Msg("finding.approval.part.deadline", "decide_by", a.DecideBy.UTC().Format(time.RFC3339))
	}
	return notificationdom.Msg(code, "status", approvalSubject(statusLabel(a.RequestedStatus)),
		"finding_prefix", prefix, "expiry", expiry, "deadline", deadline)
}

// approvalSubject is the nested message naming what a request is about: a
// status label (statusLabel) or "severity change".
func approvalSubject(label string) *notificationdom.Message {
	switch label {
	case "false positive":
		return notificationdom.Msg("finding.approval.subject.false_positive")
	case "accepted risk":
		return notificationdom.Msg("finding.approval.subject.accepted_risk")
	case "severity change":
		return notificationdom.Msg("finding.approval.subject.severity_change")
	}
	return notificationdom.Msg("finding.approval.subject.other")
}

// vexFindingsPart is the optional list of finding titles in a VEX notice
// (an empty value when there is none).
func vexFindingsPart(names []string, visible int) any {
	if len(names) == 0 {
		return ""
	}
	var more any = ""
	if visible > len(names) {
		more = notificationdom.Msg("finding.approval.part.more", "count", visible-len(names))
	}
	return notificationdom.Msg("finding.approval.part.vex_findings", "findings", strings.Join(names, "; "), "more", more)
}

// codeOther is the code segment of a value that is not one.
const codeOther = "other"

// codeSegment makes a value safe as a message code segment (lower-case a-z,
// 0-9 and underscore; anything else is "other").
func codeSegment(v string) string {
	if v == "" {
		return codeOther
	}
	for _, r := range v {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return codeOther
		}
	}
	return v
}

// approvalMailBody is the email of a request. Every value from the
// organization is escaped; the link only opens the inbox (sign-in, the
// approve permission and the data scope authorize).
func (s *VulnerabilityService) approvalMailBody(a *vulnerability.Approval, findingTitle string) string {
	link := weblink.Console(s.webBaseURL, approvalInboxURL, a.TenantID.String())
	return fmt.Sprintf(`<p>A finding request is waiting for your decision.</p>
<p>%s</p>
<p>Another person must approve or reject it; the requester cannot. Review it: <a href="%s">%s</a> (sign-in required).</p>`,
		html.EscapeString(approvalSummary(a, findingTitle)), html.EscapeString(link), html.EscapeString(link))
}

// oneLineTitle bounds a finding title for a notification.
// noticeTitleRunes caps a finding title in a decision notice line.
const noticeTitleRunes = 160

func oneLineTitle(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	const limit = 160
	if len(s) > limit {
		cut := limit
		for cut > 0 && (s[cut]&0xC0) == 0x80 {
			cut--
		}
		s = s[:cut] + "..."
	}
	return s
}

// NotifyApprovalSettingsChanged tells the organization's approvers (owners,
// administrators and holders of findings:approve), except the actor, that the
// approval settings changed. Best effort.
func (s *VulnerabilityService) NotifyApprovalSettingsChanged(ctx context.Context, tenantID, actorID, title, body string, msg ...*notificationdom.Message) {
	var message *notificationdom.Message
	if len(msg) > 0 {
		message = msg[0]
	}
	if s.approverDir == nil || s.approvalInApp == nil {
		return
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return
	}
	all, err := s.approverDir.FindingApprovers(ctx, tid)
	if err != nil {
		s.logger.Warn("approval settings notice: list approvers", "error", logger.SanitizeError(err))
		return
	}
	for _, ap := range all {
		if ap.UserID == actorID {
			continue
		}
		uid, err := shared.IDFromString(ap.UserID)
		if err != nil {
			continue
		}
		if err := s.approvalInApp.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tid, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeFindingApproval, Title: title, Body: body, Message: message,
			Severity: notificationdom.SeverityHigh, ResourceType: "settings", URL: weblink.FindingApprovals,
		}); err != nil {
			s.logger.Warn("approval settings notice: in-app", "error", logger.SanitizeError(err))
		}
	}
}

// maxVEXNoticeFindings bounds one VEX notice: how many findings are read
// for titles and how many titles are named.
const (
	maxVEXNoticeFindings = 1000
	maxVEXNoticeTitles   = 5
)

// NotifyVEXRequests tells the approvers about the false-positive requests
// VEX statements in one scan report made (a platform actor requested them;
// nobody is excluded as requester). Batched: each approver gets one in-app
// notice and one email per report, counting only the findings in their own
// data scope and naming at most a few of their titles; an approver who can
// see none of them is not told. Best effort: the requests exist already.
func (s *VulnerabilityService) NotifyVEXRequests(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) {
	if s.approverDir == nil || len(findingIDs) == 0 {
		return
	}
	if len(findingIDs) > maxVEXNoticeFindings {
		findingIDs = findingIDs[:maxVEXNoticeFindings]
	}
	approvers, err := s.approverDir.FindingApprovers(ctx, tenantID)
	if err != nil {
		s.logger.Warn("vex notice: list approvers", "error", logger.SanitizeError(err))
		return
	}
	findings, err := s.findingRepo.GetByIDs(ctx, tenantID, findingIDs)
	if err != nil {
		s.logger.Warn("vex notice: read findings", "error", logger.SanitizeError(err))
		return
	}
	titles := make(map[shared.ID]string, len(findings))
	for _, f := range findings {
		if f.TenantID() == tenantID {
			titles[f.ID()] = findingNameText(f)
		}
	}
	for _, ap := range approvers {
		uid, err := shared.IDFromString(ap.UserID)
		if err != nil {
			continue
		}
		visible := s.findingsVisibleTo(ctx, tenantID, uid, findingIDs)
		if len(visible) == 0 {
			continue
		}
		names := make([]string, 0, maxVEXNoticeTitles)
		for _, id := range visible {
			if t := oneLineTitle(titles[id]); t != "" && len(names) < maxVEXNoticeTitles {
				names = append(names, t)
			}
		}
		title := notifymsg.Counted(len(visible), "false-positive request", "false-positive requests") + " from VEX statements " + awaitVerb(len(visible)) + " a decision"
		body := "A VEX statement in a scan report says the component is not affected; a person decides."
		if len(names) > 0 {
			body += " " + strings.Join(names, "; ")
			if len(visible) > len(names) {
				body += " and " + notifymsg.Count(len(visible)-len(names)) + " more"
			}
			body += "."
		}
		if s.approvalInApp != nil {
			if err := s.approvalInApp.Notify(ctx, notificationdom.NotificationParams{
				TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
				NotificationType: notificationdom.TypeFindingApproval, Title: title, Body: body,
				Message: notificationdom.Msg("finding.approval.vex_requests", "count", len(visible),
					"findings_part", vexFindingsPart(names, len(visible))),
				Severity: notificationdom.SeverityMedium, ResourceType: "finding", URL: approvalInboxURL,
			}); err != nil {
				s.logger.Warn("vex notice: in-app", "error", logger.SanitizeError(err))
			}
		}
		if s.approvalMail != nil && ap.Email != "" {
			s.approvalMail.SendFindingApprovalMail(ctx, tenantID.String(), []string{ap.Email}, "[Findings] "+title,
				s.vexMailBody(tenantID, len(visible), names))
		}
	}
}

// findingsVisibleTo keeps the findings the user may see: in their data scope,
// and a pentest finding only by its campaign. Without a
// data-scope enforcer none is visible (fail closed): a notice must never
// name a finding nobody checked the recipient may see.
func (s *VulnerabilityService) findingsVisibleTo(ctx context.Context, tenantID, userID shared.ID, ids []shared.ID) []shared.ID {
	if s.dataScope == nil {
		return nil
	}
	scope, err := s.dataScope.ForUser(ctx, tenantID, userID)
	if err != nil {
		s.logger.Warn("vex notice: data scope", "error", logger.SanitizeError(err))
		return nil
	}
	in, err := s.dataScope.FilterFindings(ctx, scope, ids)
	if err != nil {
		s.logger.Warn("vex notice: data scope", "error", logger.SanitizeError(err))
		return nil
	}
	member, err := s.dataScope.FilterFindingCampaignsForUser(ctx, tenantID, userID, ids)
	if err != nil {
		s.logger.Warn("approver notice: campaigns", "error", logger.SanitizeError(err))
		return nil
	}
	out := make([]shared.ID, 0, len(ids))
	for _, id := range ids {
		if in(id) && member(id) {
			out = append(out, id)
		}
	}
	return out
}

// vexMailBody is the email of a VEX batch: the count and the titles the
// approver can see, escaped; the link only opens the inbox.
func (s *VulnerabilityService) vexMailBody(tenantID shared.ID, n int, titles []string) string {
	link := weblink.Console(s.webBaseURL, approvalInboxURL, tenantID.String())
	var items strings.Builder
	for _, t := range titles {
		items.WriteString("<li>" + html.EscapeString(t) + "</li>")
	}
	list := ""
	if items.Len() > 0 {
		list = "<ul>" + items.String() + "</ul>"
	}
	return fmt.Sprintf(`<p>VEX statements in a scan report requested %d false positive(s) you may decide.</p>%s
<p>A person must approve or reject each one. Review them: <a href="%s">%s</a> (sign-in required).</p>`,
		n, list, html.EscapeString(link), html.EscapeString(link))
}

// vexNoticeOutbox claims the VEX requests nobody was told about yet
// (*postgres.FindingApprovalRepository).
type vexNoticeOutbox interface {
	ClaimUnnotifiedVEXRequests(ctx context.Context, limit int) (map[shared.ID][]shared.ID, error)
}

// DispatchVEXRequestNotices sends the batched notices for the requests VEX
// statements made since the last run: one per tenant and approver. Called by
// a background job, never on the ingest path. It answers how many requests
// it announced.
func (s *VulnerabilityService) DispatchVEXRequestNotices(ctx context.Context) (int, error) {
	outbox, ok := s.approvalRepo.(vexNoticeOutbox)
	if !ok || s.approverDir == nil {
		return 0, nil
	}
	byTenant, err := outbox.ClaimUnnotifiedVEXRequests(ctx, 0)
	if err != nil {
		return 0, err
	}
	n := 0
	for tid, ids := range byTenant {
		s.NotifyVEXRequests(ctx, tid, ids)
		n += len(ids)
	}
	return n, nil
}

// decisionOutcome is how a request ended, for the notice to its requester.
type decisionOutcome string

const (
	decisionApproved decisionOutcome = "approved"
	decisionRejected decisionOutcome = "rejected"
)

// decisionOutcomeMsg is the nested message naming how a request ended.
func decisionOutcomeMsg(o decisionOutcome) *notificationdom.Message {
	switch o {
	case decisionApproved:
		return notificationdom.Msg("finding.approval.outcome.approved")
	case decisionRejected:
		return notificationdom.Msg("finding.approval.outcome.rejected")
	}
	return notificationdom.Msg("finding.approval.outcome.other")
}

// requesterMayHear reports whether the requester is still an active member
// who can read the finding: their notice names the finding, so it is sent
// under the same rules as the finding itself (data scope, or the pentest
// campaign for a pentest finding). Fail closed: no membership check wired,
// or any lookup error, sends nothing.
func (s *VulnerabilityService) requesterMayHear(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, requester shared.ID) bool {
	if s.assigneeChecker == nil {
		return false
	}
	if ok, err := s.assigneeChecker.IsActiveTenantMember(ctx, tenantID, requester); err != nil || !ok {
		return false
	}
	if isPentest(f) {
		_, err := s.resolvePentestViewer(ctx, tenantID, f, requester.String(), false)
		return err == nil
	}
	if s.dataScope == nil {
		return true
	}
	err := s.dataScope.AssertFindingForUser(ctx, tenantID, requester, f.ID())
	if err != nil && !errors.Is(err, shared.ErrNotFound) {
		s.logger.Warn("requester notice: data scope", "error", logger.SanitizeError(err))
	}
	return err == nil
}

// notifyRequesterDecided tells the person who asked for a status or severity
// change how it ended: approved or rejected, with the finding title and never
// the justification or the reason of the decision. Nothing for the requester's
// own action (a withdrawal), for a requester who left or lost sight of the
// finding. Best effort: the decision is saved already.
func (s *VulnerabilityService) notifyRequesterDecided(ctx context.Context, tenantID, findingID, requester, actor shared.ID, subject string, outcome decisionOutcome) {
	if s.approvalInApp == nil || requester.IsZero() || requester == actor {
		return
	}
	f, err := s.findingRepo.GetByID(ctx, tenantID, findingID)
	if err != nil || !s.requesterMayHear(ctx, tenantID, f, requester) {
		return
	}
	finding := s.noticeTitleMax(ctx, f, noticeTitleRunes)
	s.mailAbout(ctx, tenantID, workmail.KindRequestDecided, notificationdom.TypeFindingApproval, f.Severity(), requester, &actor, findingID)
	s.sendDecisionNotice(ctx, tenantID, findingID, requester,
		fmt.Sprintf("Your %s request was %s", subject, outcome), finding.text(), "/findings/"+findingID.String(),
		notificationdom.Msg("finding.approval.decided", "subject", approvalSubject(subject), "outcome", decisionOutcomeMsg(outcome), "finding", finding.value()))
}

func (s *VulnerabilityService) sendDecisionNotice(ctx context.Context, tenantID shared.ID, findingID, requester shared.ID, title, body, url string, msg *notificationdom.Message) {
	uid, fid := requester, findingID
	if err := s.approvalInApp.Notify(ctx, notificationdom.NotificationParams{
		TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
		NotificationType: notificationdom.TypeFindingApproval, Title: title, Body: body, Message: msg,
		Severity: notificationdom.SeverityMedium, ResourceType: "finding", ResourceID: &fid, URL: url,
	}); err != nil {
		s.logger.Warn("requester notice: in-app notification", "error", logger.SanitizeError(err))
	}
}

// notifyBatchRequesterDecided is notifyRequesterDecided for a group
// exception: one notice with the number of findings, sent only when the
// requester can read every member finding.
func (s *VulnerabilityService) notifyBatchRequesterDecided(ctx context.Context, tenantID shared.ID, b *vulnerability.ApprovalBatch, members []vulnerability.ApprovalBatchMember, actor shared.ID, outcome decisionOutcome) {
	if s.approvalInApp == nil || b == nil || b.RequestedBy.IsZero() || b.RequestedBy == actor || len(members) == 0 {
		return
	}
	severity := make(map[shared.ID]vulnerability.Severity, len(members))
	for _, m := range members {
		f, err := s.findingRepo.GetByID(ctx, tenantID, m.FindingID)
		if err != nil || !s.requesterMayHear(ctx, tenantID, f, b.RequestedBy) {
			return
		}
		severity[m.FindingID] = f.Severity()
	}
	for _, m := range members {
		s.mailAbout(ctx, tenantID, workmail.KindRequestDecided, notificationdom.TypeFindingApproval, severity[m.FindingID], b.RequestedBy, &actor, m.FindingID)
	}
	title, body, msg := batchDecidedNotice(b.RequestedStatus, members, outcome)
	s.sendDecisionNotice(ctx, tenantID, members[0].FindingID, b.RequestedBy, title, body, "/findings/approvals", msg)
}

// batchDecidedNotice words the notice of a decided group exception. An
// approved group counts the findings the approval was given to, never the
// findings asked for: a member the approver left out, and a member whose
// finding had changed while the group waited (its request was canceled),
// are named apart ("2 findings approved, 1 left out"). A rejected group
// counts every member.
func batchDecidedNotice(requested vulnerability.FindingStatus, members []vulnerability.ApprovalBatchMember, outcome decisionOutcome) (title, body string, msg *notificationdom.Message) {
	subject := statusLabel(string(requested))
	title = fmt.Sprintf("Your %s group request was %s", subject, outcome)
	if outcome != decisionApproved {
		return title, notifymsg.Counted(len(members), "finding", "findings"),
			notificationdom.Msg("finding.approval.batch_decided", "subject", approvalSubject(subject),
				"outcome", decisionOutcomeMsg(outcome), "count", len(members))
	}
	var approved, leftOut, skipped int
	for _, m := range members {
		switch m.Status {
		case vulnerability.ApprovalStatusApproved:
			approved++
		case vulnerability.ApprovalStatusRejected:
			leftOut++
		default:
			skipped++
		}
	}
	body = notifymsg.Counted(approved, "finding", "findings") + " approved"
	var leftOutPart, skippedPart any = "", ""
	if leftOut > 0 {
		body += fmt.Sprintf(", %d left out", leftOut)
		leftOutPart = notificationdom.Msg("finding.approval.part.left_out", "count", leftOut)
	}
	if skipped > 0 {
		body += fmt.Sprintf(", %d skipped (already changed)", skipped)
		skippedPart = notificationdom.Msg("finding.approval.part.skipped", "count", skipped)
	}
	return title, body, notificationdom.Msg("finding.approval.batch_approved", "subject", approvalSubject(subject),
		"count", approved, "left_out", leftOutPart, "skipped", skippedPart)
}

// awaitVerb agrees "await" with a count.
func awaitVerb(n int) string {
	if n == 1 {
		return "awaits"
	}
	return "await"
}

// findingNameText is the name of a finding as text that leaves the server
// (the approvals API, the bell, mail): the name the finding page uses, with
// secrets and e-mail addresses masked by the platform's one masker, then one
// line and cut. Masking comes before the cut, so a cut cannot leave half a
// secret that no pattern matches.
func findingNameText(f *vulnerability.Finding) string {
	return oneLineTitle(safetext.MaskEmails(safetext.RedactSecrets(f.DisplayName())))
}
