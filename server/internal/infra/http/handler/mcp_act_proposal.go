package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A change that waits for a person has three steps, kept apart so that each
// place that shows one runs the same first and last step:
//
//  1. prepareAct checks the change as the person and describes it. It knows
//     no connection and no request.
//  2. The change is stored and shown: to a connected application's person on
//     a page (askOnPage).
//  3. The press carries exactly the stored change out (mcp_press.go).

// actProposal is a change that was checked and described and not made.
type actProposal struct {
	Tool *mcpTool
	// Args are the canonical arguments; Digest binds a confirmation to them.
	Args   json.RawMessage
	Digest string
	// Summary and Message are what the person is shown, worked out by the
	// server; text the AI wrote is a value of its own.
	Summary string
	Message *mcpoauthapp.SummaryMessage
	// Items are the records with their values before and after.
	Items []ChangeItem
	// Left are the records the caller named that stay as they are.
	Left []ChangeResult
	// SignIn is the sign-in rule that the press must pass.
	SignIn stepup.Tier
	// View is the card of a tool with a plan.
	View *ChangeView
	// Why is who makes the change wait; "" says nothing about it.
	Why aiact.AskCause
}

// prepareAct is step 1: args and canonical come from strictArgs.
func (h *MCPHandler) prepareAct(ctx context.Context, tenantID string, tool *mcpTool, args map[string]any, canonical json.RawMessage) (*actProposal, error) {
	a := &actProposal{Tool: tool, Args: canonical, Digest: mcpoauthapp.ArgsDigest(tool.Name, args)}
	if tool.plan != nil {
		return a, h.plan(ctx, tenantID, a, nil, nil)
	}
	var err error
	a.Summary, a.Message, err = tool.prepare(ctx, tenantID, canonical)
	return a, err
}

// plan works out the records and the card of a. only is nil the first time,
// and later the records the person was shown; left are those the card counted
// as left out, which are not planned again.
func (h *MCPHandler) plan(ctx context.Context, tenantID string, a *actProposal, only []string, left []ChangeCount) error {
	c, err := a.Tool.plan(ctx, tenantID, a.Args, only)
	if err != nil {
		return err
	}
	a.SignIn = a.Tool.signInTier(a.Args)
	if a.SignIn != stepup.TierCritical && c.SignIn != "" { // critical includes the other rule
		a.SignIn = c.SignIn
	}
	if c.View.SignInAgain, err = h.asksSignIn(ctx, tenantID, a.SignIn); err != nil {
		return err
	}
	if a.Tool.carry != nil {
		if err := c.check(); err != nil {
			return err
		}
	}
	c.View.LeftOut = addCounts(left, c.View.LeftOut)
	a.Items, a.Left, a.View = c.Items, c.Left, &c.View
	a.Summary, a.Message, err = c.View.message()
	return err
}

// stored is the proposal as the platform keeps it.
func (a *actProposal) stored() (mcpoauthapp.Proposal, error) {
	p := mcpoauthapp.Proposal{Tool: a.Tool.Name, Args: a.Args, ArgsDigest: a.Digest, Summary: a.Summary, Message: a.Message}
	if len(a.Items) == 0 {
		return p, nil
	}
	var err error
	p.Items, err = json.Marshal(a.Items)
	return p, err
}

// actChange is the check of step 3 for a tool without plan: what is no longer as shown (the values of
// the message); nil: nothing, or the tool has nothing to compare.
func (t *mcpTool) actChange(ctx context.Context, tenantID string, shown map[string]any) (*ConfirmationChange, error) {
	if t.changed == nil {
		return nil, nil //nolint:nilnil // nothing to compare
	}
	return t.changed(ctx, tenantID, shown)
}

// askOnPage is step 2 for a connected application: the change waits on our
// page, and the application is told where.
func (h *MCPHandler) askOnPage(r *http.Request, p *mcpoauthapp.Principal, a *actProposal) map[string]any {
	var pending *mcpoauthapp.PendingConfirmation
	stored, err := a.stored()
	if err == nil {
		pending, err = h.confirmer.RequestConfirmation(r.Context(), mcpoauthapp.OriginOf(p), stored, mcpoauthapp.Actor{
			IP: auditClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
		})
	}
	if err != nil {
		h.logger.Warn("mcp confirmation request failed", "error", logger.SanitizeError(err))
		if errors.Is(err, mcpoauthapp.ErrSummaryTooLong) {
			return tooLongToShow(classifyMCPError(err))
		}
		return toolErrorResult(classifyMCPError(err))
	}
	asks, words := waitingAsks(a)
	answer := map[string]any{
		"asks":               asks,
		fieldLink:            pending.URL,
		argStatus:            statusConfirmationRequired,
		"confirmation_url":   pending.URL,
		"confirmation_id":    pending.ID,
		fieldPollAfter:       pollConfirmationSeconds,
		"expires_in_seconds": int(pending.EndsIn.Seconds()),
		answerNext: "Nothing has changed yet. Ask the user to open confirmation_url and confirm; the platform then does it by itself. " +
			"Read the outcome with get_status (kind confirmation) before you say that it is done.",
	}
	if a.Why != "" {
		answer["asking"] = h.asking(a.Why, p.TenantID)
		answer[answerNext] = fmt.Sprint(answer[answerNext], sayAskingNext)
	}
	if len(a.Left) > 0 {
		answer[fieldLeftOut] = a.Left
	}
	if stay := fixLeftOf(a.Message); len(stay) > 0 {
		answer[fieldLeftOut] = stay
	}
	text, _ := json.Marshal(answered(answer, answerWaiting, sayNotDoneYet+"The user must confirm on the page in link."+words))
	return toolResult(string(headFirst(text)), false)
}

// confirmationLimitSay is the sentence for the person.
func confirmationLimitSay(e *mcpoauth.ConfirmationLimitError) string {
	if len(e.Waiting) == 0 {
		return sayNotDone + "Too many changes were not confirmed in the last hour. Try again later."
	}
	return sayNotDone + "Too many changes wait for your answer. Open their links and answer them first."
}

// confirmationLimitText says which limit was reached, where the person answers
// what waits, and until when.
func confirmationLimitText(e *mcpoauth.ConfirmationLimitError) string {
	var b strings.Builder
	n := len(e.Waiting)
	if e.HourFull {
		fmt.Fprintf(&b, "the user left unanswered or refused %d changes of this application in an hour, the most allowed; nothing was changed.", mcpoauth.MaxConfirmationsPerHour)
	} else {
		fmt.Fprintf(&b, "%d changes of this application already wait for the user, the most allowed; nothing was changed.", n)
	}
	if n > 0 {
		fmt.Fprintf(&b, " %d waiting, for the user to open and answer:", n)
		for _, w := range e.Waiting {
			b.WriteString(" " + w.URL)
		}
		fmt.Fprintf(&b, " (the first ends at %s).", e.Waiting[0].ExpiresAt.UTC().Format(time.RFC3339))
	}
	first := " Ask again after a wait of"
	switch {
	case !e.HourFull:
		first = " Ask again after the user answers one, or after"
	case n > 0:
		first = " Ask again after the user confirms one, or after"
	}
	wait := waitSeconds(e.RetryAt)
	fmt.Fprintf(&b, "%s %d seconds (%d minutes).", first, wait, (wait+59)/60)
	return b.String()
}

// answerAgain is the answer to a call that names a confirmation: what became
// of that change. It never runs anything.
func (h *MCPHandler) answerAgain(ctx context.Context, p *mcpoauthapp.Principal, tool *mcpTool, digest, id string) map[string]any {
	v, err := h.confirmer.ConfirmationStatus(ctx, p, id)
	if err != nil {
		e := classifyMCPError(err)
		if e.Code == mcpErrNotFound {
			return unknownConfirmation.result("") // unknown, or of another connection
		}
		h.logger.Warn("mcp confirmation status failed", "error", logger.SanitizeError(err))
		return toolErrorResult(e)
	}
	page := h.confirmer.ConfirmationPage(v.TenantID.String(), v.ID.String())
	if v.Tool != tool.Name || v.ArgsDigest != digest {
		return otherArguments.result(page)
	}
	status := confirmationState(v)
	if status != string(mcpoauth.ConfirmationUsed) {
		return confirmationAnswers[status].result(page)
	}
	res, err := storedAnswer(v.Result, id)
	if err != nil {
		return toolErrorResult(mcpError{Code: mcpErrInternal, Message: mcpInternalText})
	}
	// The database keeps neither the order of the fields nor their spacing.
	var answer bytes.Buffer
	if err := json.Compact(&answer, res.Answer); err != nil {
		return toolErrorResult(mcpError{Code: mcpErrInternal, Message: mcpInternalText})
	}
	return toolResult(string(headFirst(answer.Bytes())), res.Outcome == outcomeFailed || res.Outcome == outcomeUnknown)
}

// States of a confirmation besides the stored ones.
const (
	statusExpired = "expired"
	statusRunning = "running"
	// statusUnknown: the server stopped while the change ran.
	statusUnknown = "unknown"
)

// confirmationState is the state of v now. A change has pressTimeout from the
// press, and a minute to store its result.
func confirmationState(v *mcpoauthapp.ConfirmationView) string {
	switch {
	case v.Status == mcpoauth.ConfirmationUsed && len(v.Result) > 0, v.Status == mcpoauth.ConfirmationDenied:
		return string(v.Status)
	case v.Status == mcpoauth.ConfirmationUsed && time.Since(v.DecidedAt) > pressTimeout+time.Minute:
		return statusUnknown
	case v.Status == mcpoauth.ConfirmationUsed:
		return statusRunning
	case v.Waits():
		return string(mcpoauth.ConfirmationPending)
	}
	return statusExpired
}
