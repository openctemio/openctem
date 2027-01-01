package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The head of an answer: state says what happened and say is a sentence the
// assistant can repeat to the person. Both are the platform's own words and
// counts, never text of a finding, an asset or a comment. An answer that did
// not carry the change out starts with "NOT DONE".

const (
	fieldState = "state"
	fieldSay   = "say"
	fieldLink  = "link"
)

// The states of an answer. There are no others.
const (
	answerDone = "done"
	// answerPartlyDone: some records were changed and some were not. It is
	// never "done": an assistant may read only the state.
	answerPartlyDone     = "partly_done"
	answerWaiting        = "waiting"
	answerRefused        = "refused"
	answerNothingChanged = "nothing_changed"
	answerUnknown        = "unknown"
)

// nextAfterPart is the step after a change that was made only in part.
const nextAfterPart = "Read the records that were left before you call anything again, and tell the user which ones they are."

const (
	sayNotDone    = "NOT DONE. "
	sayNotDoneYet = "NOT DONE YET. "
	sayDone       = "Done. "
	sayPartlyDone = "DONE ONLY IN PART. "
	sayMaybeDone  = "This may be done already. "
)

// writeInterrupted is a change that stopped after it started: it may have been
// made, so the answer is to read first, never to call again.
func writeInterrupted(args json.RawMessage) mcpError {
	e := mcpError{Code: mcpErrOutcomeUnknown, Message: "the call stopped after it started, so the change may have been made. Read the current state first."}
	if bytes.Contains(args, []byte(`"finding_id`)) {
		e.say = sayMaybeDone + "Read the finding before you try again."
	}
	e.next = "Read the current state first, then decide whether anything is left to do."
	return e
}

// errorHead is the state and the sentence of a failed call with this code.
func errorHead(code string) (state, say string) {
	switch code {
	case mcpErrPermissionDenied:
		return answerRefused, sayNotDone + "Your role or this connection does not include this."
	case mcpErrForbidden:
		return answerRefused, sayNotDone + "Your role does not include this."
	case mcpErrAIActOff:
		return answerRefused, sayNotDone + "Your organization does not let AI do this. Do it in " + brand.Name() + "."
	case mcpErrCampaignRestricted:
		return answerRefused, sayNotDone + "The campaign does not allow this."
	case mcpErrModuleDisabled:
		return answerRefused, sayNotDone + "Your organization has this feature off."
	case mcpErrConnectionRequired:
		return answerRefused, sayNotDone + "This needs an application that a person connected."
	case mcpErrEvidenceFirst:
		return answerNothingChanged, sayNotDone + "The evidence of this finding was not read first."
	case mcpErrNotFound:
		return answerNothingChanged, sayNotDone + "There is no such item, or you cannot see it."
	case mcpErrInvalidArgument:
		return answerNothingChanged, sayNotDone + "The call was not accepted as it was written."
	case mcpErrConflict:
		return answerNothingChanged, sayNotDone + "The item changed or already has a request. Read it again."
	case mcpErrOutcomeUnknown:
		return answerUnknown, sayMaybeDone + "Read the current state before you try again."
	case mcpErrUnavailable, mcpErrInternal:
		return answerNothingChanged, sayNotDone + "Nothing was changed. You can try again."
	case mcpErrRateLimited:
		return answerNothingChanged, sayNotDone + "A limit was reached. Wait, then go on with the rest."
	case mcpErrTooOften:
		return answerNothingChanged, sayNotDone + "There were too many calls. Try again later."
	default:
		return answerNothingChanged, sayNotDone + "The server could not complete this call."
	}
}

// headFirst writes an answer with state and say before everything else, so
// that they are read first and survive a cut at the end.
func headFirst(text []byte) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(text, &m) != nil || m[fieldSay] == nil {
		return text
	}
	rest := make([]string, 0, len(m))
	for k := range m {
		if k != fieldState && k != fieldSay {
			rest = append(rest, k)
		}
	}
	slices.Sort(rest)
	var b bytes.Buffer
	b.WriteByte('{')
	for _, k := range append([]string{fieldState, fieldSay}, rest...) {
		if m[k] == nil {
			continue
		}
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		key, _ := json.Marshal(k)
		b.Write(key)
		b.WriteByte(':')
		b.Write(m[k])
	}
	b.WriteByte('}')
	return b.Bytes()
}

// answered adds the head to the answer of a tool.
func answered(out map[string]any, state, say string) map[string]any {
	out[fieldState], out[fieldSay] = state, say
	return out
}

// waitingAsks is what a change that waits for its press asks for, and the
// words for it: the act, how many records and, for a finding status, which.
func waitingAsks(a *actProposal) (asks map[string]any, words string) {
	act, kind, count, to := a.Tool.Name, changeKindFinding, 0, ""
	if v := a.View; v != nil {
		act, kind, count = v.Act, v.Kind, v.Count
		for _, f := range v.Fields {
			// Only a status of the platform's own list is repeated; other
			// values can be text that people wrote.
			if s, err := vulnerability.ParseFindingStatus(f.New.Value); f.Name == argStatus && kind == changeKindFinding && act != actAssign && err == nil {
				to = s.String()
			}
		}
	} else {
		var args struct {
			FindingID  string   `json:"finding_id"`
			FindingIDs []string `json:"finding_ids"`
		}
		_ = json.Unmarshal(a.Args, &args)
		if count = len(args.FindingIDs); count == 0 && args.FindingID != "" {
			count = 1
		}
		if a.Message != nil { // the page is of fewer where some stay as they are
			if n, ok := a.Message.Params[fixParamCount].(int); ok {
				count = n
			}
		}
	}
	asks = map[string]any{"act": act}
	if count == 0 {
		return asks, ""
	}
	noun := "record"
	if kind == changeKindFinding {
		noun = changeKindFinding
	}
	if count > 1 {
		noun += "s"
	}
	asks["count"] = count
	words = fmt.Sprintf(" %d %s", count, noun)
	if to != "" {
		asks["to"] = to
		words += " to " + strings.ReplaceAll(to, "_", " ")
	}
	return asks, words + "."
}
