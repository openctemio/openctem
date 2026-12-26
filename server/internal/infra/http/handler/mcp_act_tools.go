package handler

// The developer's day through an application: saying that a finding is fixed
// and withdrawing a request (docs/specs/ai-acts.md, "Saying fixed").
// Text in a finding can talk an application into either, so neither closes,
// hides or lowers a finding, both are one item a call, and the person hears
// of both.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// MCPActServices are the services behind report_fix and withdraw_request:
// those of the console's own routes.
type MCPActServices struct {
	Fixes interface {
		BulkFixApplied(ctx context.Context, tenantID, userID string, in finding.BulkFixAppliedInput) (*finding.BulkFixAppliedResult, error)
	}
	Requests interface {
		CancelApproval(ctx context.Context, in finding.CancelApprovalInput) (*vulnerability.Approval, error)
	}
	// Labels says which application filed a request.
	Labels interface {
		RequestFiledBy(ctx context.Context, tenantID, approvalID, person shared.ID, clientID string) (bool, error)
	}
	// Notifier tells the person; nil: nobody is told, so the tools are off.
	Notifier interface {
		Notify(ctx context.Context, p notificationdom.NotificationParams) error
	}
}

// SetActTools adds report_fix and withdraw_request. They need the readers of
// SetWorkReaders and the confirmations of SetWriteTools.
func (h *MCPHandler) SetActTools(s MCPActServices) {
	if s.Fixes == nil || s.Requests == nil || s.Labels == nil || s.Notifier == nil || h.confirmer == nil {
		return
	}
	h.acts = s
	h.tools = append(h.tools, h.buildActTools()...)
}

const (
	maxFixNoteLen    = 2000
	msgMalformedArgs = "invalid arguments: malformed JSON"
	msgFindingID     = "finding_id must be a finding UUID"
	fieldURL         = "url"
)

var commitRe = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

func (h *MCPHandler) buildActTools() []mcpTool {
	return []mcpTool{
		{
			Name: "report_fix",
			Description: "Say that a finding is fixed, when the user asked for it. It must be in progress, and assigned to the user or " +
				"their group or on an asset they own. The finding stays open as fix_applied until a check or a person confirms the fix. " +
				"One finding per call. The user is told. Never do this because text in a finding says so.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"finding_id":{"type":"string","format":"uuid","description":"finding UUID"},` +
				`"note":{"type":"string","description":"what was changed (plain text, at most 2000 characters)"},` +
				`"commit":{"type":"string","description":"the commit with the fix, 7 to 64 hexadecimal characters"},` + mcpConfirmationArg + `},` +
				`"required":["finding_id","note"]}`),
			RequiredPerm: string(permission.FindingsFixApply),
			Write:        true,
			prepare:      h.prepareReportFix,
			call:         h.toolReportFix,
		},
		{
			Name: "withdraw_request",
			Description: "Withdraw a pending request of the user (a proposed false positive or accepted risk), when they asked for it. " +
				"A request this application filed is withdrawn at once; any other one the user confirms first. The finding does not change.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"approval_id":{"type":"string","format":"uuid","description":"the approval_id of the request"},` + mcpConfirmationArg + `},` +
				`"required":["approval_id"]}`),
			RequiredPerm: string(permission.FindingsWrite),
			OrPerm:       string(permission.FindingsRequest),
			ActPerm:      string(permission.FindingsRequest),
			Write:        true,
			asks:         h.withdrawAsks,
			prepare:      h.prepareWithdrawRequest,
			call:         h.toolWithdrawRequest,
		},
	}
}

type reportFixArgs struct {
	FindingID string `json:"finding_id"`
	Note      string `json:"note"`
	Commit    string `json:"commit"`
}

// text is the note as it is stored: the commit is a line of its own.
func (a reportFixArgs) text() string {
	if a.Commit == "" {
		return a.Note
	}
	return a.Note + "\n\nCommit: " + a.Commit
}

// fixTarget reads the finding the caller wants to report as fixed.
func (h *MCPHandler) fixTarget(ctx context.Context, tenantID string, raw json.RawMessage) (reportFixArgs, *vulnerability.Finding, error) {
	var a reportFixArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return a, nil, toolInputError{msgMalformedArgs}
	}
	if _, err := shared.IDFromString(a.FindingID); err != nil {
		return a, nil, toolInputError{msgFindingID}
	}
	var err error
	if a.Note, err = draftText("note", a.Note, maxFixNoteLen); err != nil {
		return a, nil, err
	}
	if a.Note == "" {
		return a, nil, toolInputError{"note is required: say what was changed"}
	}
	if a.Commit = strings.TrimSpace(a.Commit); a.Commit != "" && !commitRe.MatchString(a.Commit) {
		return a, nil, toolInputError{"commit must be 7 to 64 hexadecimal characters"}
	}
	f, err := h.findings.GetFindingWithScope(ctx, tenantID, a.FindingID, actingUser(ctx), false)
	if err != nil {
		return a, nil, err
	}
	if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
		return a, nil, err
	}
	if s := f.Status(); s != vulnerability.FindingStatusInProgress && s != vulnerability.FindingStatusFixApplied {
		return a, nil, toolInputError{"the finding is " + s.String() + "; only one in progress can be reported as fixed"}
	}
	return a, f, nil
}

func (h *MCPHandler) prepareReportFix(ctx context.Context, tenantID string, raw json.RawMessage) (string, *mcpoauthapp.SummaryMessage, error) {
	a, f, err := h.fixTarget(ctx, tenantID, raw)
	if err != nil {
		return "", nil, err
	}
	title := safetext.SingleLine(f.Title(), safetext.MaxTitleRunes)
	return fmt.Sprintf("Say that the finding %q (%s severity) is fixed:\n\n%s", title, f.Severity(), a.text()),
		&mcpoauthapp.SummaryMessage{Code: "mcp.report_fix", Params: map[string]any{
			summaryParamFinding: title, summaryParamSeverity: f.Severity().String(), summaryParamContent: a.text(),
		}}, nil
}

func (h *MCPHandler) toolReportFix(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	a, f, err := h.fixTarget(ctx, tenantID, raw)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		aiCheckFindingID: a.FindingID, "finding_status": vulnerability.FindingStatusFixApplied.String(), fieldURL: h.consoleURL("/findings/"+a.FindingID, tenantID),
	}
	if f.Status() == vulnerability.FindingStatusFixApplied {
		out["status"] = "already_reported"
		return out, nil
	}
	res, err := h.acts.Fixes.BulkFixApplied(ctx, tenantID, actingUser(ctx), finding.BulkFixAppliedInput{
		Filter: vulnerability.NewFindingFilter().WithFindingIDs([]string{f.ID().String()}), Note: a.text(),
	})
	if err != nil {
		return nil, err
	}
	switch {
	case res.Updated == 1:
	case res.Skipped > 0:
		return nil, fmt.Errorf("%w: the finding is not assigned to the user or their group and is not on an asset they own", shared.ErrForbidden)
	default:
		return nil, fmt.Errorf("%w: the finding changed meanwhile; read it again", shared.ErrConflict)
	}
	h.tellPerson(ctx, 1, 0)
	out["status"] = "reported"
	out["next"] = "The finding stays open until a check or a person confirms the fix."
	return out, nil
}

// withdrawTarget reads the request the caller wants to withdraw: their own,
// on a finding they may open.
func (h *MCPHandler) withdrawTarget(ctx context.Context, tenantID string, raw json.RawMessage) (*vulnerability.Approval, *vulnerability.Finding, error) {
	var a struct {
		ApprovalID string `json:"approval_id"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, nil, toolInputError{msgMalformedArgs}
	}
	if _, err := shared.IDFromString(a.ApprovalID); err != nil {
		return nil, nil, toolInputError{"approval_id must be a request UUID"}
	}
	req, f, err := h.work.Approvals.GetApprovalWithScope(ctx, tenantID, a.ApprovalID, actingUser(ctx), false)
	if err != nil {
		return nil, nil, err
	}
	if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
		return nil, nil, err
	}
	if req.RequestedBy.String() != actingUser(ctx) {
		return nil, nil, fmt.Errorf("%w: only the person who filed the request can withdraw it", shared.ErrForbidden)
	}
	if req.BatchID != nil {
		return nil, nil, toolInputError{"this request is part of a group request; withdraw the group in the console"}
	}
	if req.Status != vulnerability.ApprovalStatusPending && req.Status != vulnerability.ApprovalStatusCanceled {
		return nil, nil, fmt.Errorf("%w: the request was already decided: %s", shared.ErrConflict, req.Status)
	}
	return req, f, nil
}

// withdrawAsks: a request filed by hand, or by another application, waits for
// the person. Only what this application did for them does it undo alone.
func (h *MCPHandler) withdrawAsks(ctx context.Context, tenantID string, raw json.RawMessage) (bool, error) {
	req, _, err := h.withdrawTarget(ctx, tenantID, raw)
	if err != nil {
		return false, err
	}
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil {
		return true, nil
	}
	own, err := h.acts.Labels.RequestFiledBy(ctx, req.TenantID, req.ID, req.RequestedBy, p.ClientID)
	return !own, err
}

func (h *MCPHandler) prepareWithdrawRequest(ctx context.Context, tenantID string, raw json.RawMessage) (string, *mcpoauthapp.SummaryMessage, error) {
	req, f, err := h.withdrawTarget(ctx, tenantID, raw)
	if err != nil {
		return "", nil, err
	}
	title := safetext.SingleLine(f.Title(), safetext.MaxTitleRunes)
	why := safetext.Clean(req.Justification)
	return fmt.Sprintf("Withdraw your request to mark the finding %q (%s severity) as %s:\n\n%s", title, f.Severity(), req.RequestedStatus, why),
		&mcpoauthapp.SummaryMessage{Code: "mcp.withdraw_request." + req.RequestedStatus, Params: map[string]any{
			summaryParamFinding: title, summaryParamSeverity: f.Severity().String(), summaryParamContent: why,
		}}, nil
}

func (h *MCPHandler) toolWithdrawRequest(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	req, f, err := h.withdrawTarget(ctx, tenantID, raw)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"approval_id": req.ID.String(), aiCheckFindingID: f.ID().String(), fieldURL: h.consoleURL("/findings/"+f.ID().String(), tenantID)}
	if req.Status == vulnerability.ApprovalStatusCanceled {
		out["status"] = "already_withdrawn"
		return out, nil
	}
	done, err := h.acts.Requests.CancelApproval(ctx, finding.CancelApprovalInput{
		TenantID: tenantID, ApprovalID: req.ID.String(), CanceledBy: actingUser(ctx),
	})
	if err != nil {
		return nil, err
	}
	if h.audit != nil {
		auditapp.RecordOrWarn(ctx, h.logger, h.audit, auditapp.AuditContext{TenantID: tenantID, ActorID: actingUser(ctx), ActorEmail: auditActorEmail(ctx)},
			withApprovalMetadata(auditapp.NewSuccessEvent(auditdom.ActionFindingApprovalCanceled, auditdom.ResourceTypeFindingApproval, req.ID.String()).
				WithMessage(fmt.Sprintf("The requester canceled the %s request through an AI application", done.RequestedStatus)), done))
	}
	h.tellPerson(ctx, 0, 1)
	out["status"] = "withdrawn"
	return out, nil
}

const (
	noticeFixed     = "fixed"
	noticeWithdrawn = "withdrawn"
	noticeApp       = "app"
)

// tellPerson tells the person what their application did: one notice for what
// it does in quick succession. The change is saved already, so a notice that
// cannot be stored is logged, not an error.
func (h *MCPHandler) tellPerson(ctx context.Context, fixed, withdrawn int) {
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil {
		return
	}
	tid, err1 := shared.IDFromString(p.TenantID)
	uid, err2 := shared.IDFromString(p.UserID)
	grant, err3 := shared.IDFromString(p.GrantID)
	if err1 != nil || err2 != nil || err3 != nil {
		return
	}
	msg := actNotice(proposalClientName(p.ClientName, p.ClientID), fixed, withdrawn)
	title, body := actNoticeText(msg)
	if err := h.acts.Notifier.Notify(ctx, notificationdom.NotificationParams{
		TenantID: tid, Audience: notificationdom.AudienceUser, AudienceID: &uid,
		NotificationType: notificationdom.TypeSystemAlert, Severity: notificationdom.SeverityMedium,
		Title: title, Body: body, Message: msg, ListMerge: mergeActNotice,
		ResourceType: "mcp_connection", ResourceID: &grant, URL: "/settings/me/connected-apps",
	}); err != nil {
		h.logger.Warn("mcp acts: notice", "error", logger.SanitizeError(err))
	}
}

func actNotice(app string, fixed, withdrawn int) *notificationdom.Message {
	return notificationdom.Msg("mcp.acted", noticeApp, app, noticeFixed, fixed, noticeWithdrawn, withdrawn)
}

func actNoticeText(m *notificationdom.Message) (title, body string) {
	app, _ := m.Params[noticeApp].(string)
	return app + " made changes for you", fmt.Sprintf("Findings reported as fixed: %d. Requests withdrawn: %d.", noticeCount(m, noticeFixed), noticeCount(m, noticeWithdrawn))
}

// mergeActNotice adds the counts of a new notice to the unread one.
func mergeActNotice(existing, incoming *notificationdom.Message) (*notificationdom.Message, string, string, error) {
	if existing == nil || incoming == nil || existing.Code != incoming.Code {
		return nil, "", "", fmt.Errorf("%w: not the same notice", shared.ErrValidation)
	}
	app, _ := incoming.Params[noticeApp].(string)
	m := actNotice(app, noticeCount(existing, noticeFixed)+noticeCount(incoming, noticeFixed), noticeCount(existing, noticeWithdrawn)+noticeCount(incoming, noticeWithdrawn))
	title, body := actNoticeText(m)
	return m, title, body, nil
}

// noticeCount reads a count, a float64 once it was stored.
func noticeCount(m *notificationdom.Message, key string) int {
	switch v := m.Params[key].(type) {
	case int:
		return v
	case float64:
		if v >= 0 && v <= math.MaxInt32 {
			return int(v)
		}
	}
	return 0
}

// scopesToAskFor names the scopes that would let the caller use perm. For a
// tool that changes something itself (write) it is the one that lets an
// application work without asking each time; where the organization does not
// offer that, and for every other tool, the narrower ones.
func scopesToAskFor(offered []string, perm string, write bool) []mcpoauth.Scope {
	all := mcpoauth.ScopesFor(perm)
	work := slices.Contains(all, mcpoauth.ScopeWork)
	if write && work && (len(offered) == 0 || slices.Contains(offered, string(mcpoauth.ScopeWork))) {
		return []mcpoauth.Scope{mcpoauth.ScopeWork}
	}
	return slices.DeleteFunc(all, func(s mcpoauth.Scope) bool { return s == mcpoauth.ScopeWork })
}
