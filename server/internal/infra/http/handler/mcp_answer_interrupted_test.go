package handler

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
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
			h, conf := newFullMCP(), &fakeConfirmer{}
			h.confirmer = conf
			ran := false
			// No records are prepared, and no scope is asked for: what counts
			// is how the call ends.
			tn := h.toolNamed(tool.Name)
			tn.plan, tn.carry, tn.changed, tn.more, tn.Scopes = nil, nil, nil, nil, nil
			tn.prepare = func(context.Context, string, json.RawMessage) (string, *mcpoauthapp.SummaryMessage, error) {
				return "a change", nil, nil
			}
			tn.call = func(context.Context, string, json.RawMessage) (any, error) {
				ran = true
				return stop()
			}
			conf.add(mcpoauthapp.OriginOf(wtConnection()),
				mcpoauthapp.Proposal{Tool: tool.Name, Args: json.RawMessage(`{}`), ArgsDigest: mcpoauthapp.ArgsDigest(tool.Name, map[string]any{}), Summary: "a change"},
				mcpoauth.ConfirmationPending)
			conf.perms = everyPerm(h)
			v, err := conf.press(h)
			if err != nil || !ran {
				t.Errorf("%s %s: the press: %v, ran %v", tool.Name, how, err, ran)
				continue
			}
			if r := resultOf(t, v); r.Outcome != outcomeUnknown {
				t.Errorf("%s %s: the page is told %s", tool.Name, how, r.Outcome)
			}
			assertUnknown(t, tool.Name+" "+how, wtRequest(t, h, true, everyPerm(h), callBody(tool.Name, `{"confirmation_id":"`+conf.last+`"}`)))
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
