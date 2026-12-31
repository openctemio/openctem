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
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// decideFindingStatusCode is the summary code of a page whose press applies
// the decision; the request page keeps its own code.
const decideFindingStatusCode = "mcp.decide_finding_status."

// decisionNote follows one tool call. The call may apply a decision only with
// one of the two set: atOnce when it was judged as a status change that runs
// without asking, confirmedNow when the person pressed a page that says the
// decision is applied, and it is still the page of now.
type decisionNote struct {
	request      *http.Request
	atOnce       bool
	confirmedNow bool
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
