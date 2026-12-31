package handler

import (
	"encoding/json"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// Where a confirmation stands, for the call that came back with it and for
// get_status. Only a confirmation of this very connection is read: any other
// one, and one that does not exist, get the same answer.

const fieldNext = "next"

// confirmationAnswer is what to say about a confirmation without a result.
// code is the error code of the call that came back with it.
type confirmationAnswer struct{ code, state, say, next string }

const (
	mcpErrWaiting = "waiting"
	// mcpErrNotConfirmed is the code for a confirmation this connection does
	// not have.
	mcpErrNotConfirmed = "not_confirmed"
)

// confirmationAnswers, by confirmationState.
var confirmationAnswers = map[string]confirmationAnswer{
	string(mcpoauth.ConfirmationPending): {mcpErrWaiting, answerWaiting,
		sayNotDoneYet + "The user has not answered. Ask them to open the page in link.",
		"After the user answers, read the outcome with get_status (kind confirmation). Nothing else is needed from you."},
	statusRunning: {mcpErrWaiting, answerWaiting,
		sayNotDoneYet + "The user confirmed and the change is being made.",
		"Read the outcome with get_status (kind confirmation) before you say that it is done."},
	string(mcpoauth.ConfirmationDenied): {"refused", answerRefused,
		sayNotDone + "The user refused. Do not ask again unless they bring it up.",
		"Stop. Do not ask again unless the user brings it up."},
	statusExpired: {"expired", answerNothingChanged,
		sayNotDone + "The user did not answer in time. Nothing was changed.",
		"Ask whether they still want it, then call again without confirmation_id."},
	statusUnknown: {mcpErrOutcomeUnknown, answerUnknown,
		sayMaybeDone + "Read the current state before you try again.",
		"Read the current state first, then decide whether anything is left to do."},
}

var otherArguments = confirmationAnswer{"different_arguments", answerNothingChanged,
	sayNotDone + "These arguments differ from what the user was asked.",
	"Call again without confirmation_id to ask the user about these arguments."}

var unknownConfirmation = confirmationAnswer{mcpErrNotConfirmed, answerNothingChanged,
	sayNotDone + "This confirmation does not belong to this connection. Ask for a new one.",
	"Call again without confirmation_id."}

// head adds the answer to out. link is the page of the confirmation.
func (a confirmationAnswer) head(out map[string]any, link string) {
	answered(out, a.state, a.say)[fieldNext] = a.next
	if link != "" {
		out[fieldLink] = link
	}
	if a.code == mcpErrWaiting {
		out[fieldPollAfter] = pollConfirmationSeconds
	}
}

// result is the failed result of a call that came back with the
// confirmation: this call carried nothing out.
func (a confirmationAnswer) result(link string) map[string]any {
	out := map[string]any{fieldError: mcpError{Code: a.code, Message: a.say, Retryable: a.code == mcpErrWaiting}}
	a.head(out, link)
	b, _ := json.Marshal(out)
	return toolResult(string(headFirst(b)), true)
}

// tooLongToShow is the failed result of an action the confirmation page could
// not show whole: the assistant writes it shorter.
func tooLongToShow(e mcpError) map[string]any {
	e.say = sayNotDone + "The text is too long to show. Shorten it below 12,000 characters."
	return toolErrorResult(e)
}
