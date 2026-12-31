package handler

import (
	"context"
	"encoding/json"
	"errors"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Where a confirmation stands, and what that means for the call that came back
// with it and for get_status. Only a confirmation of this very connection is
// read: any other one, and one that does not exist, get the same answer.

const (
	confirmationExpired = "expired"
	confirmationLapsed  = "confirmed_expired"
	fieldNext           = "next"
)

// confirmationAnswer is what to say about one reason a confirmation was not
// used; code is the error code of the failed call.
type confirmationAnswer struct{ code, state, say, next string }

// confirmationAnswers, by the status of the confirmation. "approved" is a
// confirmation the user gave that this call did not match.
var confirmationAnswers = map[string]confirmationAnswer{
	string(mcpoauth.ConfirmationPending): {"waiting", answerWaiting,
		sayNotDoneYet + "The user has not answered. Ask them to open the page in link.",
		"After the user answers, call again with the same arguments and confirmation_id."},
	string(mcpoauth.ConfirmationDenied): {"refused", answerRefused,
		sayNotDone + "The user refused. Do not ask again unless they bring it up.",
		"Stop. Do not ask again unless the user brings it up."},
	confirmationExpired: {"expired", answerNothingChanged,
		sayNotDone + "The user did not answer in time. Nothing was changed.",
		"Ask whether they still want it, then call again without confirmation_id."},
	confirmationLapsed: {confirmationExpired, answerNothingChanged,
		sayNotDone + "The user confirmed, but it was not used in time. Nothing was changed.",
		"Ask whether they still want it, then call again without confirmation_id."},
	string(mcpoauth.ConfirmationUsed): {"used", answerUnknown,
		"This confirmation was already used. Read the current state before you do anything else.",
		"Read the current state. Ask for a new confirmation only if the change is not there."},
	string(mcpoauth.ConfirmationApproved): {"different_arguments", answerNothingChanged,
		sayNotDone + "These arguments differ from what the user confirmed.",
		"Call again without confirmation_id to ask the user about these arguments."},
}

// mcpErrNotConfirmed is the code for a confirmation this connection does not
// have.
const mcpErrNotConfirmed = "not_confirmed"

var unknownConfirmation = confirmationAnswer{mcpErrNotConfirmed, answerNothingChanged,
	sayNotDone + "This confirmation does not belong to this connection. Ask for a new one.",
	"Call again without confirmation_id."}

// confirmationState is the status of a confirmation, past its time included.
func confirmationState(c *mcpoauthapp.ConfirmationView) string {
	if c.Expired && c.Status != mcpoauth.ConfirmationUsed && c.Status != mcpoauth.ConfirmationDenied {
		if c.Status == mcpoauth.ConfirmationApproved {
			return confirmationLapsed
		}
		return confirmationExpired
	}
	return string(c.Status)
}

// reportedStatus is the status get_status gives: a confirmation that ran out
// is "expired" whether or not the user had confirmed it; say tells them apart.
func reportedStatus(c *mcpoauthapp.ConfirmationView) string {
	if s := confirmationState(c); s != confirmationLapsed {
		return s
	}
	return confirmationExpired
}

// unusableConfirmation is the failed result of a call whose confirmation could
// not be used: nothing was carried out by this call.
func (h *MCPHandler) unusableConfirmation(ctx context.Context, p *mcpoauthapp.Principal, id string) map[string]any {
	answer, link := unknownConfirmation, ""
	if r, ok := h.confirmer.(mcpConfirmationStatus); ok {
		c, err := r.ConfirmationStatus(ctx, p, id)
		switch {
		case err == nil:
			if a, known := confirmationAnswers[confirmationState(c)]; known {
				answer, link = a, c.URL
			}
		case !errors.Is(err, shared.ErrNotFound): //errmap:ok a tool result of the MCP protocol, not an HTTP error answer
			h.logger.Warn("mcp confirmation read failed", "error", logger.SanitizeError(err))
			return toolErrorResult(classifyMCPError(err))
		}
	}
	b, _ := json.Marshal(struct {
		State string   `json:"state"`
		Say   string   `json:"say"`
		Link  string   `json:"link,omitempty"`
		Next  string   `json:"next"`
		Error mcpError `json:"error"`
	}{answer.state, answer.say, link, answer.next, mcpError{Code: answer.code, Message: answer.say}})
	return toolResult(string(b), true)
}

// tooLongToShow is the failed result of an action the confirmation page could
// not show whole: the assistant writes it shorter.
func tooLongToShow(e mcpError) map[string]any {
	say := sayNotDone + "The text is too long to show. Shorten it below 12,000 characters."
	b, _ := json.Marshal(struct {
		State string   `json:"state"`
		Say   string   `json:"say"`
		Error mcpError `json:"error"`
	}{answerNothingChanged, say, e})
	return toolResult(string(b), true)
}

// confirmationStatusHead adds state, say and link to the answer of get_status
// about a confirmation.
func confirmationStatusHead(out map[string]any, c *mcpoauthapp.ConfirmationView) {
	status := confirmationState(c)
	a := confirmationAnswers[status]
	state, say := a.state, a.say
	if status == string(mcpoauth.ConfirmationApproved) {
		state, say = answerWaiting, sayNotDoneYet+"The user confirmed. Call the tool again with this confirmation."
		out[fieldNext] = "Call " + c.Tool + " again with the same arguments and confirmation_id."
	} else if a.next != "" {
		out[fieldNext] = a.next
	}
	if say == "" {
		return
	}
	out[fieldState], out[fieldSay] = state, say
	if c.URL != "" {
		out[fieldLink] = c.URL
	}
}
