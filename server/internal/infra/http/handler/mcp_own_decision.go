package handler

// A signed-in person's own decision through their own connection: when the
// organization lets one person decide, propose_finding_status applies it, at
// once or, where the person or the organization asked to be asked, once the
// person confirms it on a page that says so. In every other case it files a
// request. See docs/architecture/mcp-authorization.md, "Deciding through a
// connection".

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const (
	// decideFindingStatusCode is the summary code of a page whose press
	// applies the decision; the request page keeps its own code.
	decideFindingStatusCode = "mcp.decide_finding_status."

	summaryParamStatus        = "status"
	summaryParamClosureReason = "closure_reason"
	summaryParamNote          = "note"
	summaryParamExpiresAt     = "expires_at"

	// changeDecisionRequest: the person may no longer decide this alone.
	changeDecisionRequest = "decision_request"
)

// decisionNote follows one tool call. The call may apply a decision only with
// one of the two set: atOnce when it was judged as a status change that runs
// without asking, confirmedNow when the person confirmed a page that said the
// decision is applied, and that is still so.
type decisionNote struct {
	request      *http.Request
	atOnce       bool
	confirmedNow bool
	// unasked: the call runs without a press.
	unasked bool
}

type decisionNoteKey struct{}

// withDecisionNote returns ctx and r carrying the same new note.
func withDecisionNote(ctx context.Context, r *http.Request) (context.Context, *http.Request) {
	n := &decisionNote{}
	r = r.WithContext(context.WithValue(r.Context(), decisionNoteKey{}, n))
	n.request = r
	return context.WithValue(ctx, decisionNoteKey{}, n), r
}

func decisionNoteOf(ctx context.Context) *decisionNote {
	n, _ := ctx.Value(decisionNoteKey{}).(*decisionNote)
	return n
}

// connectionMayDecide: the person let this connection change findings, the
// organization still offers that, and it lets AI change a finding's status.
func connectionMayDecide(ctx context.Context, p *mcpoauthapp.Principal) bool {
	granted := func(s mcpoauth.Scope) bool { return slices.Contains(p.Scopes, s) && offeredByPolicy(ctx, s) }
	return slices.ContainsFunc([]mcpoauth.Scope{mcpoauth.ScopeWrite, mcpoauth.ScopeFindingsWork}, granted) &&
		aiact.DecideAct(mcpPolicyOf(ctx).AIActs(), permission.FindingsStatus.String(), aiact.Facts{}) != aiact.WayNever
}

// personMayApprove: the person holds findings:approve. A connection's own
// permissions never include it, so it is read from what the person holds.
func personMayApprove(ctx context.Context) bool {
	if p := middleware.GetMCPPrincipal(ctx); p != nil {
		return p.HeldAll || slices.Contains(p.Held, permission.FindingsApprove.String())
	}
	return requesterMayDecideAlone(ctx)
}

// ownDecisionInput is the request the decision is judged and recorded as.
func ownDecisionInput(ctx context.Context, tenantID string, a proposeStatusArgs, via string) finding.RequestApprovalInput {
	return finding.RequestApprovalInput{
		TenantID: tenantID, FindingID: a.FindingID, RequestedStatus: a.Status,
		Justification: a.Justification, RequestedBy: actingUser(ctx), ExpiresAt: a.ExpiresAt,
		ClosureReason: a.ClosureReason, RequestedVia: via,
		Source: string(vulnerability.SourceMCP),
	}
}

// personDecidesAlone applies the web's rule to the person, who may approve.
func (h *MCPHandler) personDecidesAlone(ctx context.Context, tenantID string, a proposeStatusArgs) (bool, error) {
	if !personMayApprove(ctx) {
		return false, nil
	}
	in := ownDecisionInput(ctx, tenantID, a, proposalClientName("", ""))
	in.OwnDecision, in.CanApprove = true, true
	return h.approvals.DecidesAlone(ctx, in)
}

// decidesNow: this call would apply the decision.
// Never without a connection a person made.
func (h *MCPHandler) decidesNow(ctx context.Context, tenantID string, a proposeStatusArgs) (bool, error) {
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil || !connectionMayDecide(ctx, p) {
		return false, nil
	}
	now, err := h.personDecidesAlone(ctx, tenantID, a)
	if errors.Is(err, vulnerability.ErrAlreadyFalsePositive) {
		return false, nil // the call answers that nothing is left to do
	}
	return now, err
}

// decisionActs: a call that would apply the decision is a status change, so
// asking before status changes, or keeping them from AI, covers it too. One
// that only files a request is not.
func (h *MCPHandler) decisionActs(ctx context.Context, tenantID string, raw json.RawMessage) ([]aiact.Group, error) {
	a, err := parseProposeStatusArgs(raw)
	if err != nil {
		return nil, err
	}
	if _, err := h.proposalFinding(ctx, tenantID, a.FindingID); err != nil {
		return nil, err
	}
	now, err := h.decidesNow(ctx, tenantID, a)
	if err != nil || !now {
		return nil, err
	}
	return []aiact.Group{aiact.GroupStatus}, nil
}

// decideFindingStatusChanged checks a page that promised to apply the decision,
// at the press and again at the call. A request page promises nothing more
// than the request, which the call files whatever changed.
func (h *MCPHandler) decideFindingStatusChanged(ctx context.Context, tenantID string, shown map[string]any) (*ConfirmationChange, error) {
	str := func(k string) string { v, _ := shown[k].(string); return v }
	if str(summaryParamStatus) == "" {
		return nil, nil //nolint:nilnil // a request page
	}
	a := proposeStatusArgs{
		FindingID: str(summaryParamFindingID), Status: str(summaryParamStatus),
		ClosureReason: str(summaryParamClosureReason), Justification: str(summaryParamNote),
	}
	if until := str(summaryParamExpiresAt); until != "" {
		a.ExpiresAt = &until
	}
	c := ConfirmationChanged{ID: a.FindingID, Reason: changeGone}
	stopped := func() (*ConfirmationChange, error) {
		return &ConfirmationChange{Count: 1, Findings: []ConfirmationChanged{c}, Follows: []string{}}, nil
	}
	f, err := h.proposalFinding(ctx, tenantID, a.FindingID)
	if errors.Is(err, shared.ErrNotFound) { //errmap:ok the confirm page shows the finding as gone, not an error answer
		return stopped()
	}
	if err != nil {
		return nil, err
	}
	c.Title = shownTitle(f, maxFixTitleRunes)
	if f.Severity().String() != str(summaryParamSeverity) {
		c.Reason = changeSeverity
		return stopped()
	}
	// At the press there is no connection; its grant is checked at the call.
	p := middleware.GetMCPPrincipal(ctx)
	now := false
	if p == nil || connectionMayDecide(ctx, p) {
		now, err = h.personDecidesAlone(ctx, tenantID, a)
	}
	switch {
	case errors.Is(err, vulnerability.ErrAlreadyFalsePositive): //errmap:ok the confirm page shows what changed
		c.Reason = changeStatus
		return stopped()
	case errors.Is(err, shared.ErrValidation), errors.Is(err, shared.ErrForbidden), errors.Is(err, shared.ErrConflict): //errmap:ok the confirm page says the rules no longer allow it
		c.Reason = changeRules
		return stopped()
	case err != nil:
		return nil, err
	case !now:
		c.Reason = changeDecisionRequest
		return stopped()
	}
	if n := decisionNoteOf(ctx); n != nil {
		n.confirmedNow = true
	}
	return nil, nil //nolint:nilnil // still as shown
}

// auditOwnDecision records a decision applied through a connection: the same
// event as on the web, with the connection.
func (h *MCPHandler) auditOwnDecision(ctx context.Context, tenantID string, approval *vulnerability.Approval) {
	n, p := decisionNoteOf(ctx), middleware.GetMCPPrincipal(ctx)
	if h.audit == nil || n == nil || p == nil {
		return
	}
	event := finding.WithApprovalMetadata(approvalRequestAudit(approval), approval).
		WithMetadata("requested_via", approval.RequestedVia).
		WithMetadata("grant_id", p.GrantID).
		WithMetadata("client_id", p.ClientID).
		WithMetadata("client_name", p.ClientName)
	auditapp.RecordOrWarn(ctx, h.logger, h.audit, mcpAuditContext(n.request, tenantID), event)
}
