package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A change that waits for a person has three steps, kept apart so that each
// place that shows one runs the same first and last step:
//
//  1. prepareAct checks the change as the person and describes it. It knows
//     no connection and no request.
//  2. The change is shown: to a connected application's person on a page
//     (askOnPage).
//  3. After the press, actChange says whether the change still is what was
//     shown, and callTool carries it out with exactly the arguments of step 1.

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
}

// prepareAct is step 1: args and canonical come from strictArgs.
func (h *MCPHandler) prepareAct(ctx context.Context, tenantID string, tool *mcpTool, args map[string]any, canonical json.RawMessage) (*actProposal, error) {
	a := &actProposal{Tool: tool, Args: canonical, Digest: mcpoauthapp.ArgsDigest(tool.Name, args)}
	var err error
	if tool.plan == nil {
		a.Summary, a.Message, err = tool.prepare(ctx, tenantID, canonical)
		return a, err
	}
	c, err := tool.plan(ctx, tenantID, canonical, nil)
	if err != nil {
		return nil, err
	}
	a.Items = c.Items
	a.Summary, a.Message, err = c.View.message()
	return a, err
}

// actChange is the check of step 3: what is no longer as shown (the values of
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
	pending, err := h.confirmer.RequestConfirmationWith(r.Context(), p, a.Tool.Name, a.Digest, a.Summary, a.Message, mcpoauthapp.Actor{
		IP: auditClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	})
	if err != nil {
		h.logger.Warn("mcp confirmation request failed", "error", logger.SanitizeError(err))
		return toolErrorResult(classifyMCPError(err))
	}
	text, _ := json.Marshal(map[string]any{
		argStatus:            statusConfirmationRequired,
		"confirmation_url":   pending.URL,
		"confirmation_id":    pending.ID,
		"expires_in_seconds": int(pending.EndsIn.Seconds()),
		answerNext: "Ask the user to open confirmation_url and confirm. Then call " + a.Tool.Name +
			" again with the same arguments and confirmation_id; once confirmed it works once, within " +
			strconv.Itoa(int(mcpoauth.ConfirmationUseTTL.Minutes())) + " minutes of the press. Nothing has changed yet.",
	})
	return toolResult(string(text), false)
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
	first := ""
	switch {
	case !e.HourFull:
		first = "after the user answers one, or "
	case n > 0:
		first = "after the user confirms one, or "
	}
	fmt.Fprintf(&b, " Ask again %sin %d minutes.", first, waitMinutes(e.RetryAt))
	return b.String()
}

// takeConfirmed uses up the confirmation id of exactly this change and checks
// that it still is what the page showed. It returns the refusal to send, or
// nil when the change may be carried out.
func (h *MCPHandler) takeConfirmed(r *http.Request, p *mcpoauthapp.Principal, tool *mcpTool, digest, id string) map[string]any {
	ctx := r.Context()
	if err := h.confirmer.UseConfirmation(ctx, p, id, tool.Name, digest); err != nil {
		if errors.Is(err, mcpoauth.ErrConfirmationRequired) {
			return toolErrorResult(mcpError{Code: "not_confirmed", Message: "the confirmation is missing, refused, expired, already used, or for " +
				"other arguments. Call again without confirmation_id to get a new confirmation link."})
		}
		h.logger.Warn("mcp confirmation use failed", "error", logger.SanitizeError(err))
		return toolErrorResult(classifyMCPError(err))
	}
	if err := h.stillAsShown(ctx, p, tool, id); err != nil {
		h.actStopped(r, p, id, err)
		return toolErrorResult(classifyMCPError(err))
	}
	return nil
}
