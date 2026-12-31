package handler

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
)

// A write that stops after it started may have been made: the answer is
// "unknown" and says to read first, never to try again.

var interruptions = map[string]func() (any, error){
	"time out": func() (any, error) { return nil, context.DeadlineExceeded },
	"cancel":   func() (any, error) { return nil, context.Canceled },
	"fault":    func() (any, error) { return nil, errors.New("connection reset") },
	"panic":    func() (any, error) { panic("boom") },
}

func assertUnknown(t *testing.T, name string, resp map[string]any) {
	t.Helper()
	res, _ := resp["result"].(map[string]any)
	out, text, isErr := answerOf(t, res)
	fault, _ := out["error"].(map[string]any)
	if !isErr || out["state"] != "unknown" || fault["code"] != "outcome_unknown" || fault["retryable"] != false {
		t.Errorf("%s: %s", name, text)
		return
	}
	say, _ := out["say"].(string)
	next, _ := out["next"].(string)
	message, _ := fault["message"].(string)
	if !strings.HasPrefix(say, "This may be done already. Read ") || !strings.Contains(next, "Read ") {
		t.Errorf("%s: does not say to read first: %s", name, text)
	}
	if strings.Contains(strings.ToLower(message+next), "try again") {
		t.Errorf("%s: says to try again: %s", name, text)
	}
}

// Every write tool, after the person confirmed it.
func TestAnInterruptedWriteSaysUnknown(t *testing.T) {
	for _, tool := range changingTools(newFullMCP()) {
		if !tool.Write {
			continue
		}
		for how, stop := range interruptions {
			h := newFullMCP()
			// Confirmed already: the arguments are only the confirmation, so
			// no tool needs records to be prepared.
			args := `{"confirmation_id":"` + wtConfirmation + `"}`
			h.confirmer = &fakeConfirmer{approved: map[string]string{
				wtConfirmation: mcpoauthapp.ArgsDigest(tool.Name, map[string]any{"confirmation_id": wtConfirmation}),
			}}
			ran := false
			h.toolNamed(tool.Name).changed = nil
			h.toolNamed(tool.Name).call = func(context.Context, string, json.RawMessage) (any, error) {
				ran = true
				return stop()
			}
			resp := wtRequest(t, h, true, everyPerm(h), callBody(tool.Name, args))
			if !ran {
				t.Errorf("%s: never ran: %v", tool.Name, resp)
				break
			}
			assertUnknown(t, tool.Name+" "+how, resp)
		}
	}
}

// A read that stops changed nothing, and may be called again.
func TestAnInterruptedReadSaysNothingChanged(t *testing.T) {
	h := newFullMCP()
	h.toolNamed("finding_stats").call = func(context.Context, string, json.RawMessage) (any, error) {
		return nil, context.DeadlineExceeded
	}
	res, _ := wtRequest(t, h, true, everyPerm(h), callBody("finding_stats", `{}`))["result"].(map[string]any)
	out := assertNotDoneRead(t, res)
	if fault, _ := out["error"].(map[string]any); fault["retryable"] != true {
		t.Errorf("%v", out)
	}
}

func assertNotDoneRead(t *testing.T, res map[string]any) map[string]any {
	t.Helper()
	out, text, _ := answerOf(t, res)
	if out["state"] != "nothing_changed" || out["say"] != "NOT DONE. Nothing was changed. You can try again." {
		t.Errorf("read: %s", text)
	}
	return out
}
