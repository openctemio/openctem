package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Write tools (docs/architecture/mcp-authorization.md, "Changes"). A write
// tool runs only for a connection a person made (an OAuth token, never an
// oct_ key) that holds a write scope the organization allows. It runs at once
// unless the person or the organization asks to be asked (mcp_acts.go). Then
// the call returns where to confirm, and the press there runs the action once
// (mcp_press.go).

// mcpConfirmer stores proposed changes and what became of them
// (*mcpoauthapp.Service).
type mcpConfirmer interface {
	RequestConfirmation(ctx context.Context, o mcpoauthapp.Origin, a mcpoauthapp.Proposal, actor mcpoauthapp.Actor) (*mcpoauthapp.PendingConfirmation, error)
	// RecordChange stores a change that runs at once.
	RecordChange(ctx context.Context, o mcpoauthapp.Origin, a mcpoauthapp.Proposal) (shared.ID, error)
	GetConfirmation(ctx context.Context, tenantID, userID, id shared.ID) (*mcpoauthapp.ConfirmationView, error)
	// ConfirmationStatus is GetConfirmation for the connection that asked.
	ConfirmationStatus(ctx context.Context, p *mcpoauthapp.Principal, id string) (*mcpoauthapp.ConfirmationView, error)
	ConfirmationPage(tenantID, id string) string
	ReplaceConfirmation(ctx context.Context, v *mcpoauthapp.ConfirmationView, a mcpoauthapp.Proposal) (*mcpoauthapp.ConfirmationView, error)
	ClaimConfirmation(ctx context.Context, v *mcpoauthapp.ConfirmationView, actor mcpoauthapp.Actor, chosen ...string) error
	SaveConfirmationResult(ctx context.Context, tenantID, id shared.ID, result json.RawMessage) error
	// ConfirmationStopped records why a press did nothing.
	ConfirmationStopped(ctx context.Context, tenantID, userID, id shared.ID, reason string, actor mcpoauthapp.Actor)
	// PrincipalOfConnection is what the connection may do now.
	PrincipalOfConnection(ctx context.Context, tenantID, userID, grantID shared.ID) (*mcpoauthapp.Principal, error)
}

// mcpFindingCommenter adds a comment to a finding (*finding.VulnerabilityService).
type mcpFindingCommenter interface {
	AddFindingCommentWithInput(ctx context.Context, in finding.AddFindingCommentInput) (*vulnerability.FindingComment, error)
	// CommentVisibilityFor checks the requested visibility for the caller
	// before the person is asked to confirm.
	CommentVisibilityFor(ctx context.Context, tenantID, findingID, actingUserID string, isAdmin bool, requested string) (bool, vulnerability.CommentVisibility, error)
	// CommentAudience is who would read a confirmed comment now; without a
	// finding, the caller no longer sees it.
	CommentAudience(ctx context.Context, tenantID, findingID, actingUserID string, isAdmin, toClient bool) (*vulnerability.Finding, vulnerability.CommentVisibility, error)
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
const mcpConfirmationArg = `"confirmation_id":{"type":"string","description":"only to ask about an earlier confirmation_required answer, with the same arguments"}`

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

// Fields of the answer about a comment.
const (
	fieldCommentID         = "comment_id"
	fieldCommentVisibility = "visibility"
	fieldCommentFinding    = "finding_id"
)

// The conclusion of an application on a comment: arguments, summary values and
// answer.
const (
	argCommentResult      = "result"
	argCommentNeeds       = "needs"
	argCommentKnownBy     = "known_by"
	argCommentNewEvidence = "new_evidence"
	fieldCommentKept      = "result_kept"
)

// aiKeptEarlier: the earlier result of another check stands (AIOutcome.Kept).
const aiKeptEarlier = "earlier"

// summaryParamSeverity names the finding severity in a confirmation summary's values.
const summaryParamSeverity = "severity"

func (h *MCPHandler) buildWriteTools() []mcpTool {
	return []mcpTool{{
		Name: "add_finding_comment",
		Description: "Comment on a finding, or on up to 50 with comments (internal, never sent to integrations). Pentest findings: team only unless " +
			"visibility is \"client\" (the lead or a reviewer, only if the user wants the client to read it; the " +
			"campaign's client always sets it). Give your result: list_findings with ai_checked=false then " +
			"skips the finding until it changes. The status stays.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"finding_id":{"type":"string","description":"finding UUID"},` +
			`"content":{"type":"string","description":"Markdown without HTML, max 4000 characters"},` +
			`"visibility":{"type":"string","enum":["team","client"],"description":"pentest only; team by default"},` +
			`"result":{"type":"string","enum":["` + strings.Join(vulnerability.AIResultNames(), `","`) + `"],"description":"your conclusion, content is why; not on pentest, bug bounty, red team, incident or threat intel findings"},` +
			`"needs":{"type":"array","items":{"type":"string","enum":["` + strings.Join(vulnerability.AINeedNames(), `","`) + `"]},"description":"what is missing, with needs_person and not_enough_data"},` +
			`"known_by":{"type":"string","enum":["` + strings.Join(vulnerability.AIKnownByNames(), `","`) + `"],"description":"how you know; required with real, false_positive, fix_*"},` +
			`"new_evidence":{"type":"string","enum":["` + strings.Join(vulnerability.AINewEvidenceNames(), `","`) + `"],"description":"what the earlier result lacked"},` +
			`"comments":{"type":"array","maxItems":50,"items":{"type":"object"},"description":"instead of the fields above: one per finding, without visibility"},` +
			mcpConfirmationArg + `}}`),
		RequiredPerm: string(permission.FindingsComment),
		Write:        true,
		normalize:    normalizeComments,
		check:        func(raw json.RawMessage) error { _, err := parseComments(raw); return err },
		records:      namedComments,
		list:         true,
		prepare:      h.prepareAddFindingComment,
		changed:      h.commentChanged,
		call:         h.toolAddFindingComment,
	}}
}

type addCommentArgs struct {
	FindingID  string `json:"finding_id"`
	Content    string `json:"content"`
	Visibility string `json:"visibility"`
	// Result and what comes with it are what the application concluded,
	// checked in conclusion.
	Result      string   `json:"result"`
	Needs       []string `json:"needs"`
	KnownBy     string   `json:"known_by"`
	NewEvidence string   `json:"new_evidence"`
	conclusion  *vulnerability.AIConclusion
	// Comments are several findings in one call, instead of the fields above.
	Comments []addCommentArgs `json:"comments,omitempty"`
}

// takeConclusion checks the result with what comes with it.
func (a *addCommentArgs) takeConclusion() error {
	if a.Result == "" {
		switch {
		case len(a.Needs) > 0:
			return toolInputError{"needs goes with result"}
		case a.KnownBy != "":
			return toolInputError{"known_by goes with result"}
		case a.NewEvidence != "":
			return toolInputError{"new_evidence goes with result"}
		}
		return nil
	}
	c, err := vulnerability.NewAIConclusion(a.Result, a.Needs, a.KnownBy, a.NewEvidence)
	if err != nil {
		return toolInputError{strings.TrimPrefix(err.Error(), shared.ErrValidation.Error()+": ")}
	}
	a.conclusion = c
	return nil
}

// refusedOn refuses a conclusion on a finding that stays with people.
func (a *addCommentArgs) refusedOn(f *vulnerability.Finding) error {
	if a.conclusion != nil && !f.TakesAIResult() {
		return toolInputError{"this kind of finding takes no result of an AI application; write the comment without result, needs, known_by and new_evidence"}
	}
	return nil
}

func readCommentArgs(raw json.RawMessage) (addCommentArgs, error) {
	var a addCommentArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return a, toolInputError{msgMalformedArgs}
	}
	return a, nil
}

// msgCommentsAlone refuses a list where the user would have to confirm it. It
// must not lead to a row of links.
const msgCommentsAlone = "a list of comments cannot be confirmed in one step, so nothing was written. Send one comment in each call. " +
	"Where the answer has a link, give the user that link and stop. Do not collect links."

// parseAddCommentArgs reads a call about one finding.
func parseAddCommentArgs(raw json.RawMessage) (addCommentArgs, error) {
	a, err := readCommentArgs(raw)
	if err != nil {
		return a, err
	}
	if len(a.Comments) > 0 {
		return a, toolInputError{msgCommentsAlone}
	}
	err = a.check()
	return a, err
}

// check reads one comment and writes its id and text one way.
func (a *addCommentArgs) check() error {
	id, err := shared.IDFromString(a.FindingID)
	if err != nil {
		return toolInputError{errFindingUUID}
	}
	a.FindingID = id.String()
	a.Content = strings.TrimSpace(a.Content)
	// Hidden characters (bidi, zero-width, tag characters, controls) are an
	// input error, not silently dropped: the person confirms the text and the
	// stored comment is that same text.
	norm := strings.ReplaceAll(strings.ReplaceAll(a.Content, "\r\n", "\n"), "\r", "\n")
	if safetext.Clean(norm) != norm {
		return toolInputError{"content must not contain hidden or control characters (bidirectional, zero-width, tag or control characters)"}
	}
	a.Content = norm
	if a.Content == "" || utf8.RuneCountInString(a.Content) > maxMCPCommentLen {
		return toolInputError{fmt.Sprintf("content is required, at most %d characters", maxMCPCommentLen)}
	}
	if a.Visibility != "" && a.Visibility != string(vulnerability.CommentVisibilityTeam) &&
		a.Visibility != string(vulnerability.CommentVisibilityClient) {
		return toolInputError{"visibility must be team or client"}
	}
	return a.takeConclusion()
}

// commentVisibility is who will read the comment. The caller's role in the
// campaign can make it the client's where the application did not say so; then
// it is refused, so nobody writes to a client without having asked for it.
func (h *MCPHandler) commentVisibility(ctx context.Context, tenantID string, a addCommentArgs) (pentestFinding bool, vis vulnerability.CommentVisibility, err error) {
	pentestFinding, vis, err = h.comments.CommentVisibilityFor(ctx, tenantID, a.FindingID, actingUser(ctx), false, a.Visibility)
	if err == nil && vis == vulnerability.CommentVisibilityClient && a.Visibility != string(vulnerability.CommentVisibilityClient) {
		return pentestFinding, "", toolInputError{"the campaign's client would read this comment; tell the user, and send it again, alone, with visibility client"}
	}
	return pentestFinding, vis, err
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
	if err := a.refusedOn(f); err != nil {
		return "", nil, err
	}
	pentestFinding, vis, err := h.commentVisibility(ctx, tenantID, a)
	if err != nil {
		return "", nil, err
	}
	title := shownTitle(f, safetext.MaxTitleRunes)
	summary := fmt.Sprintf("Add a comment to the finding %q (%s severity):\n\n%s", title, f.Severity(), a.Content)
	// The same action as a code and values: the web shows the AI-written
	// content and the client visibility as separate fields, so a comment that
	// imitates the visibility line cannot pass for it.
	msg := &mcpoauthapp.SummaryMessage{Code: "mcp.add_finding_comment", Params: map[string]any{
		summaryParamFindingID: a.FindingID,
		summaryParamFinding:   title, summaryParamSeverity: f.Severity().String(), summaryParamContent: a.Content,
	}}
	if c := a.conclusion; c != nil {
		msg.Params[argCommentResult] = string(c.Result)
		summary += "\n\nConclusion of the application: " + string(c.Result)
		if c.KnownBy != "" {
			msg.Params[argCommentKnownBy] = string(c.KnownBy)
			summary += "\nKnown by: " + string(c.KnownBy)
		}
		if c.NewEvidence != "" {
			msg.Params[argCommentNewEvidence] = c.NewEvidence
			summary += "\nNew evidence: " + c.NewEvidence
		}
		if len(c.Needs) > 0 {
			msg.Params[argCommentNeeds] = c.Needs
			summary += "\nStill needed: " + strings.Join(c.Needs, ", ")
		}
	}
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
	was := vulnerability.CommentVisibilityTeam
	if toClient {
		was = vulnerability.CommentVisibilityClient
	}
	f, now, err := h.comments.CommentAudience(ctx, tenantID, id, actingUser(ctx), false, toClient)
	if err != nil {
		return nil, err
	}
	c := ConfirmationChanged{ID: id, Reason: changeGone}
	if f != nil {
		if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
			return nil, err
		}
		if now == was {
			return nil, nil //nolint:nilnil // nothing changed
		}
		c.Title, c.Reason, c.Now = shownTitle(f, maxFixTitleRunes), changeAudience, string(now)
	}
	return &ConfirmationChange{Count: 1, Findings: []ConfirmationChanged{c}, Follows: []string{}}, nil
}

// connectionOf is the connection the call came through; zero for none.
func connectionOf(ctx context.Context) shared.ID {
	if p := middleware.GetMCPPrincipal(ctx); p != nil {
		if id, err := shared.IDFromString(p.GrantID); err == nil {
			return id
		}
	}
	return shared.ID{}
}

// mcpRepeatWindow is how long the same call counts as the first one repeated.
const mcpRepeatWindow = 10 * time.Minute

func (h *MCPHandler) toolAddFindingComment(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	comments, err := parseComments(raw)
	if err != nil {
		return nil, err
	}
	if len(comments) > 1 {
		return h.writeComments(ctx, tenantID, comments), nil
	}
	a := comments[0]
	c, _, err := h.writeComment(ctx, tenantID, a)
	if err != nil {
		return nil, err
	}
	out, say := commentRow(a, c)
	out[argStatus], out[fieldCommentVisibility] = answerDone, string(c.Visibility())
	return answered(out, answerDone, sayDone+say), nil
}

// commentRow is what the answer says about one written comment.
func commentRow(a addCommentArgs, c *vulnerability.FindingComment) (out map[string]any, say string) {
	out = map[string]any{fieldCommentID: c.ID().String(), fieldCommentFinding: a.FindingID}
	say = "The comment is on the finding."
	if a.conclusion != nil {
		out[argCommentResult] = string(a.conclusion.Result)
		say = sayAIOutcome(a.conclusion, c.AIOutcome(), out)
	}
	return out, say
}

// writeComment writes one comment. Scope, the AI policy and who reads it are
// checked here, at the moment of writing: each may have changed since the
// person confirmed. code says why it is not written, when that is not a fault.
func (h *MCPHandler) writeComment(ctx context.Context, tenantID string, a addCommentArgs) (*vulnerability.FindingComment, string, error) {
	f, code, err := h.seenFinding(ctx, tenantID, a.FindingID)
	if err != nil {
		return nil, code, err
	}
	if err := a.refusedOn(f); err != nil {
		return nil, leftNotAllowed, err
	}
	_, vis, err := h.commentVisibility(ctx, tenantID, a)
	if err != nil {
		if ours := (toolInputError{}); errors.As(err, &ours) {
			return nil, leftAlone, err
		}
		return nil, "", err
	}
	clientName := ""
	if p := middleware.GetMCPPrincipal(ctx); p != nil {
		clientName = p.ClientName
	}
	c, err := h.comments.AddFindingCommentWithInput(ctx, finding.AddFindingCommentInput{
		TenantID: tenantID, FindingID: a.FindingID, AuthorID: actingUser(ctx), Content: a.Content, IsInternal: true,
		// Said outright, so a role that changes this moment cannot widen it.
		ActingUserID: actingUser(ctx), Visibility: string(vis),
		Source: string(vulnerability.SourceMCP), ClientName: clientName, OnceWithin: mcpRepeatWindow,
		ConnectionID: connectionOf(ctx), Conclusion: a.conclusion,
	})
	return c, "", err
}

// sayAIOutcome puts into out what became of the conclusion n and words it. A
// result that did not take the earlier one's place is no error: said as one, an
// application would call again with evidence it does not have.
func sayAIOutcome(n *vulnerability.AIConclusion, o *vulnerability.AIOutcome, out map[string]any) string {
	yours := "The comment and your result are on the finding. Its status did not change."
	if o == nil {
		return yours
	}
	out[fieldCommentKept], out["disputed"] = o.Kept, o.Disputed
	say := yours
	if o.Kept != "yours" && o.Current != nil {
		cur := toMCPAICheck(*o.Current)
		out["current"] = cur
		switch o.Kept {
		case "same":
			say = "An earlier check gave the same result. Your comment is added."
		case aiKeptEarlier:
			of := cur.Result
			if cur.KnownBy != "" {
				of += ", " + cur.KnownBy
			}
			say = "Your comment is added. The earlier result stays: " + of + ", of " + cur.At.UTC().Format(time.DateOnly) + "."
			if n.NewEvidence == "" || n.NewEvidence == "misread" {
				say += " Yours names no evidence that it did not have."
			}
		}
	}
	if o.Disputed {
		say += " The two results contradict each other. A person decides."
	}
	return say
}

// confirmAct stores the change and answers where the person confirms it.
//
// What is stored, the text the person confirms and the action that runs all
// come from the same canonical arguments, so no spelling of the arguments (a
// duplicate key, or a key differing only in case, which encoding/json folds
// onto one struct field) can show the person one action and run another.
func (h *MCPHandler) confirmAct(r *http.Request, p *mcpoauthapp.Principal, tool *mcpTool, tenantID string, args map[string]any, canonical json.RawMessage, why aiact.AskCause) map[string]any {
	if h.confirmer == nil || (tool.prepare == nil && tool.plan == nil) {
		return toolErrorResult(mcpError{Code: mcpErrPermissionDenied, Message: "this change needs the user's confirmation, which is not available here; do it in " + brand.Name() + "."})
	}
	proposal, err := h.prepareAct(r.Context(), tenantID, tool, args, canonical)
	if err != nil {
		h.logger.Warn("mcp write tool prepare failed", "tool", tool.Name, "error", logger.SanitizeError(err))
		return toolErrorResult(classifyMCPError(err))
	}
	proposal.Why = why
	return h.askOnPage(r, p, proposal)
}
