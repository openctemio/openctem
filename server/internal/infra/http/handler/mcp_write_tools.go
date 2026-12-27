package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Write tools (docs/architecture/mcp-authorization.md, "Changes"). A write
// tool runs only for a connection a person made (an OAuth token, never an
// oct_ key) that holds a write scope the organization allows. Whether it runs
// at once or the person confirms the exact action first is decided in
// mcp_acts.go. To confirm, the first call returns where; the second, with the
// same arguments and the confirmation id, runs the action once.

// mcpConfirmer stores and consumes write-action confirmations
// (*mcpoauthapp.Service).
type mcpConfirmer interface {
	RequestConfirmationWith(ctx context.Context, p *mcpoauthapp.Principal, tool, digest, summary string, msg *mcpoauthapp.SummaryMessage, actor mcpoauthapp.Actor) (*mcpoauthapp.PendingConfirmation, error)
	UseConfirmation(ctx context.Context, p *mcpoauthapp.Principal, id, tool, digest string) error
	// GetConfirmation returns what the person was shown.
	GetConfirmation(ctx context.Context, tenantID, userID, id shared.ID) (*mcpoauthapp.ConfirmationView, error)
	// ConfirmationStopped records why a confirmed action was not done.
	ConfirmationStopped(ctx context.Context, tenantID, userID, id shared.ID, reason string, actor mcpoauthapp.Actor)
}

// mcpFindingCommenter adds a comment to a finding (*finding.VulnerabilityService).
type mcpFindingCommenter interface {
	AddFindingCommentWithInput(ctx context.Context, in finding.AddFindingCommentInput) (*vulnerability.FindingComment, error)
	// CommentVisibilityFor checks the requested visibility for the caller
	// before the person is asked to confirm.
	CommentVisibilityFor(ctx context.Context, tenantID, findingID, actingUserID string, isAdmin bool, requested string) (bool, vulnerability.CommentVisibility, error)
}

// SetWriteTools enables the write tools: confirmations and the services
// they write through. Without them no write tool is listed.
func (h *MCPHandler) SetWriteTools(confirmer mcpConfirmer, comments mcpFindingCommenter) {
	h.confirmer = confirmer
	h.comments = comments
	if confirmer != nil && comments != nil {
		h.tools = append(h.tools, h.buildWriteTools()...)
	}
}

// writeToolsUsable reports whether the request may see and call write tools.
func (h *MCPHandler) writeToolsUsable(ctx context.Context) bool {
	return h.confirmer != nil && middleware.GetMCPPrincipal(ctx) != nil
}

const maxMCPCommentLen = 4000

// statusConfirmationRequired is the answer of a change that waits for the
// person.
const statusConfirmationRequired = "confirmation_required"

// mcpConfirmationArg is the argument of every tool that may have to ask.
const mcpConfirmationArg = `"confirmation_id":{"type":"string","description":"only after a confirmation_required answer: its confirmation_id, once the user confirmed"}`

// summaryParamContent names the AI-written text in a confirmation summary's values.
const summaryParamContent = "content"

// summaryParamFindingID and summaryParamClientVisible name the finding and
// whether the campaign's client reads the comment.
const (
	summaryParamFindingID     = "finding_id"
	summaryParamClientVisible = "client_visible"
)

// summaryParamFinding names the finding title in a confirmation summary's values.
const summaryParamFinding = "finding"

// summaryParamSeverity names the finding severity in a confirmation summary's values.
const summaryParamSeverity = "severity"

func (h *MCPHandler) buildWriteTools() []mcpTool {
	return []mcpTool{{
		Name: "add_finding_comment",
		Description: "Add an internal comment to a finding (visible to the organization's members, never sent to " +
			"integrations). On a pentest finding the comment is team-only unless visibility is \"client\", which only " +
			"the campaign lead or a reviewer may set; the client then reads it, so the user confirms it first. A user who is " +
			"the campaign's client writes for the client only, so set \"client\" for them.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"finding_id":{"type":"string","description":"finding UUID"},` +
			`"content":{"type":"string","description":"comment text (plain text, at most 4000 characters)"},` +
			`"visibility":{"type":"string","enum":["team","client"],"description":"pentest findings: team (default, the campaign team only) or client (the campaign client reads it too; lead or reviewer only)"},` +
			mcpConfirmationArg + `},"required":["finding_id","content"]}`),
		RequiredPerm: string(permission.FindingsComment),
		Write:        true,
		asks:         h.commentAsks,
		prepare:      h.prepareAddFindingComment,
		changed:      h.commentChanged,
		call:         h.toolAddFindingComment,
	}}
}

type addCommentArgs struct {
	FindingID  string `json:"finding_id"`
	Content    string `json:"content"`
	Visibility string `json:"visibility"`
}

func parseAddCommentArgs(raw json.RawMessage) (addCommentArgs, error) {
	var a addCommentArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return a, toolInputError{"invalid arguments: malformed JSON"}
	}
	if _, err := shared.IDFromString(a.FindingID); err != nil {
		return a, toolInputError{"finding_id must be a finding UUID"}
	}
	a.Content = strings.TrimSpace(a.Content)
	// Hidden characters (bidi, zero-width, tag characters, controls) are an
	// input error, not silently dropped: the person confirms the text and the
	// stored comment is that same text.
	norm := strings.ReplaceAll(strings.ReplaceAll(a.Content, "\r\n", "\n"), "\r", "\n")
	if safetext.Clean(norm) != norm {
		return a, toolInputError{"content must not contain hidden or control characters (bidirectional, zero-width, tag or control characters)"}
	}
	a.Content = norm
	if a.Content == "" || utf8.RuneCountInString(a.Content) > maxMCPCommentLen {
		return a, toolInputError{fmt.Sprintf("content is required, at most %d characters", maxMCPCommentLen)}
	}
	if a.Visibility != "" && a.Visibility != string(vulnerability.CommentVisibilityTeam) &&
		a.Visibility != string(vulnerability.CommentVisibilityClient) {
		return a, toolInputError{"visibility must be team or client"}
	}
	return a, nil
}

// commentVisibility is who will read the comment. The caller's role in the
// campaign can make it the client's where the application did not say so; then
// it is refused, so nobody writes to a client without having asked for it.
func (h *MCPHandler) commentVisibility(ctx context.Context, tenantID string, a addCommentArgs) (pentestFinding bool, vis vulnerability.CommentVisibility, err error) {
	pentestFinding, vis, err = h.comments.CommentVisibilityFor(ctx, tenantID, a.FindingID, actingUser(ctx), false, a.Visibility)
	if errors.Is(err, shared.ErrForbidden) || errors.Is(err, shared.ErrValidation) { //errmap:ok says which audience is allowed, for the model that asked
		return pentestFinding, "", toolInputError{commentVisibilityRefusal(err)}
	}
	if err == nil && vis == vulnerability.CommentVisibilityClient && a.Visibility != string(vulnerability.CommentVisibilityClient) {
		return pentestFinding, "", toolInputError{"the campaign's client would read this comment; tell the user, and call again with visibility client: the user then confirms it"}
	}
	return pentestFinding, vis, err
}

// commentAsks: what a pentest campaign's client will read, the person confirms.
func (h *MCPHandler) commentAsks(ctx context.Context, tenantID string, raw json.RawMessage) (bool, error) {
	a, err := parseAddCommentArgs(raw)
	if err != nil {
		return true, err
	}
	_, vis, err := h.commentVisibility(ctx, tenantID, a)
	return vis != vulnerability.CommentVisibilityTeam, err
}

// prepareAddFindingComment checks the action and describes it for the
// person: the finding must be one the user can see, and on a pentest
// finding the summary says whether the campaign's client will read the
// comment. The visibility is one of the confirmed arguments (the digest
// covers every argument), so a confirmation for a team comment cannot be
// replayed as a client one.
func (h *MCPHandler) prepareAddFindingComment(ctx context.Context, tenantID string, raw json.RawMessage) (string, *mcpoauthapp.SummaryMessage, error) {
	a, err := parseAddCommentArgs(raw)
	if err != nil {
		return "", nil, err
	}
	f, err := h.findings.GetFindingWithScope(ctx, tenantID, a.FindingID, actingUser(ctx), false)
	if err != nil {
		return "", nil, err
	}
	if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
		return "", nil, err
	}
	pentestFinding, vis, err := h.commentVisibility(ctx, tenantID, a)
	if err != nil {
		return "", nil, err
	}
	title := safetext.SingleLine(f.Title(), safetext.MaxTitleRunes)
	summary := fmt.Sprintf("Add a comment to the finding %q (%s severity):\n\n%s", title, f.Severity(), a.Content)
	// The same action as a code and values: the web shows the AI-written
	// content and the client visibility as separate fields, so a comment that
	// imitates the visibility line cannot pass for it.
	msg := &mcpoauthapp.SummaryMessage{Code: "mcp.add_finding_comment", Params: map[string]any{
		summaryParamFindingID: a.FindingID,
		summaryParamFinding:   title, summaryParamSeverity: f.Severity().String(), summaryParamContent: a.Content,
	}}
	if pentestFinding {
		msg.Params[summaryParamClientVisible] = vis == vulnerability.CommentVisibilityClient
		visibleToClient := "no (campaign team only)"
		if vis == vulnerability.CommentVisibilityClient {
			visibleToClient = "yes"
		}
		summary += "\n\nVisible to the campaign's client: " + visibleToClient
	}
	return summary, msg, nil
}

// commentChanged compares who the page said will read the comment with who
// would read it now: a confirmed comment has the audience the person saw.
func (h *MCPHandler) commentChanged(ctx context.Context, tenantID string, shown map[string]any) (*ConfirmationChange, error) {
	id, _ := shown[summaryParamFindingID].(string)
	toClient, _ := shown[summaryParamClientVisible].(bool)
	change := func(reason, now, title string) *ConfirmationChange {
		return &ConfirmationChange{Count: 1, Follows: []string{}, Findings: []ConfirmationChanged{{ID: id, Title: title, Reason: reason, Now: now}}}
	}
	f, err := h.findings.GetFindingWithScope(ctx, tenantID, id, actingUser(ctx), false)
	if errors.Is(err, shared.ErrNotFound) || errors.Is(err, shared.ErrForbidden) || errors.Is(err, shared.ErrValidation) { //errmap:ok what changed, for the page
		return change(changeGone, "", ""), nil
	}
	if err != nil {
		return nil, err
	}
	if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
		return nil, err
	}
	want, requested := vulnerability.CommentVisibilityTeam, ""
	if toClient {
		want = vulnerability.CommentVisibilityClient
		requested = string(want)
	}
	title := safetext.SingleLine(f.Title(), maxFixTitleRunes)
	_, vis, err := h.comments.CommentVisibilityFor(ctx, tenantID, id, actingUser(ctx), false, requested)
	switch {
	case errors.Is(err, shared.ErrForbidden) || errors.Is(err, shared.ErrValidation): //errmap:ok what changed, for the page
		// The person may not write to the client any more.
		return change(changeAudience, string(vulnerability.CommentVisibilityTeam), title), nil
	case err != nil:
		return nil, err
	case vis != want:
		return change(changeAudience, string(vis), title), nil
	}
	return nil, nil //nolint:nilnil // nothing changed
}

// commentVisibilityRefusal is the reason an AI client reads when the
// requested visibility is not allowed.
func commentVisibilityRefusal(err error) string {
	if errors.Is(err, shared.ErrForbidden) {
		return "only the campaign lead or a reviewer can make a comment visible to the client; leave visibility out for a team-only comment"
	}
	return "visibility must be team or client, and applies to pentest findings only"
}

func (h *MCPHandler) toolAddFindingComment(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	a, err := parseAddCommentArgs(raw)
	if err != nil {
		return nil, err
	}
	// Scope and the AI policy again at execution: either may have changed
	// since confirmation.
	f, err := h.findings.GetFindingWithScope(ctx, tenantID, a.FindingID, actingUser(ctx), false)
	if err != nil {
		return nil, err
	}
	if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
		return nil, err
	}
	_, vis, err := h.commentVisibility(ctx, tenantID, a)
	if err != nil {
		return nil, err
	}
	clientName := ""
	if p := middleware.GetMCPPrincipal(ctx); p != nil {
		clientName = p.ClientName
	}
	c, err := h.comments.AddFindingCommentWithInput(ctx, finding.AddFindingCommentInput{
		TenantID: tenantID, FindingID: a.FindingID, AuthorID: actingUser(ctx), Content: a.Content, IsInternal: true,
		// Said outright, so a role that changes this moment cannot widen it.
		ActingUserID: actingUser(ctx), Visibility: string(vis),
		Source: string(vulnerability.SourceMCP), ClientName: clientName,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"status": "done", "comment_id": c.ID().String(), "finding_id": a.FindingID,
		"visibility": string(c.Visibility())}, nil
}

// confirmAct is the confirmation step in front of a tool's executor. It returns the result to send, or nil when the tool should run.
//
// It also returns the canonical arguments the tool must run with: the
// digest, the summary the person confirms and the executed action all come
// from these same bytes, so no spelling of the arguments (a duplicate key,
// or a key differing only in case, which encoding/json folds onto one
// struct field) can show the person one action and run another.
func (h *MCPHandler) confirmAct(r *http.Request, p *mcpoauthapp.Principal, tool *mcpTool, tenantID string, args map[string]any, canonical json.RawMessage) (map[string]any, json.RawMessage, bool) {
	ctx := r.Context()
	if h.confirmer == nil || tool.prepare == nil {
		return toolErrorResult(mcpError{Code: mcpErrPermissionDenied, Message: "this change needs the user's confirmation, which is not available here; do it in " + brand.Name() + "."}), nil, true
	}
	digest := mcpoauthapp.ArgsDigest(tool.Name, args)
	if id, _ := args["confirmation_id"].(string); id != "" {
		if err := h.confirmer.UseConfirmation(ctx, p, id, tool.Name, digest); err != nil {
			if errors.Is(err, mcpoauth.ErrConfirmationRequired) {
				return toolErrorResult(mcpError{Code: "not_confirmed", Message: "the confirmation is missing, refused, expired, already used, or for " +
					"other arguments. Call again without confirmation_id to get a new confirmation link."}), nil, true
			}
			h.logger.Warn("mcp confirmation use failed", "error", logger.SanitizeError(err))
			return toolErrorResult(classifyMCPError(err)), nil, true
		}
		if err := h.stillAsShown(ctx, p, tool, id); err != nil {
			h.actStopped(r, p, id, err)
			return toolErrorResult(classifyMCPError(err)), nil, true
		}
		return nil, canonical, false
	}
	summary, msg, err := tool.prepare(ctx, tenantID, canonical)
	if err != nil {
		h.logger.Warn("mcp write tool prepare failed", "tool", tool.Name, "error", logger.SanitizeError(err))
		return toolErrorResult(classifyMCPError(err)), nil, true
	}
	pending, err := h.confirmer.RequestConfirmationWith(ctx, p, tool.Name, digest, summary, msg, mcpoauthapp.Actor{
		IP: auditClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	})
	if err != nil {
		h.logger.Warn("mcp confirmation request failed", "error", logger.SanitizeError(err))
		return toolErrorResult(classifyMCPError(err)), nil, true
	}
	text, _ := json.Marshal(map[string]any{
		"status":             statusConfirmationRequired,
		"confirmation_url":   pending.URL,
		"confirmation_id":    pending.ID,
		"expires_in_seconds": int(mcpoauth.ConfirmationTTL.Seconds()),
		"next": "Ask the user to open confirmation_url and confirm. Then call " + tool.Name +
			" again with the same arguments and confirmation_id. Nothing has changed yet.",
	})
	return toolResult(string(text), false), nil, true
}
