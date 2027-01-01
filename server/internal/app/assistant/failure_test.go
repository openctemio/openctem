package assistant

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
)

// Every way an AI provider fails (docs/specs/in-product-assistant.md, Failures;
// scenarios 38 to 41). What an answer over HTTP means, and when it is asked for
// again, is the client's and tested there (internal/infra/llm).

// standIn answers the n-th call (from 0).
type standIn func(ctx context.Context, n int) (*llm.CompletionResponse, error)

// scripted is a provider that answers with a standIn.
type scripted struct {
	*replay
	says  standIn
	calls int
}

func (s *scripted) Complete(ctx context.Context, _ llm.CompletionRequest) (*llm.CompletionResponse, error) {
	s.calls++
	return s.says(ctx, s.calls-1)
}

// marker is text of the provider that must never reach the person.
const marker = "provider-internal-text"

func says(content, finish string) standIn {
	return func(context.Context, int) (*llm.CompletionResponse, error) {
		return &llm.CompletionResponse{Content: content, StopReason: finish, PromptTokens: 9, CompletionTokens: 3}, nil
	}
}

func fails(class error) standIn {
	return func(context.Context, int) (*llm.CompletionResponse, error) {
		return nil, fmt.Errorf("%w: %s", class, marker)
	}
}

func silent(ctx context.Context, _ int) (*llm.CompletionResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// then answers the first calls with steps, one each, and the rest with last.
func then(last standIn, steps ...standIn) standIn {
	return func(ctx context.Context, n int) (*llm.CompletionResponse, error) {
		if n < len(steps) {
			return steps[n](ctx, n)
		}
		return last(ctx, n)
	}
}

func TestFailures_EachHasOneEnd(t *testing.T) {
	good := says(`{"answer":"There are 56 open."}`, "stop")
	stats := says(`{"tool":"finding_stats","args":{}}`, "stop")
	const none = "" // an answer
	for _, tc := range []struct {
		name    string
		says    standIn
		reason  string
		counted bool
		calls   int // the most the provider is asked
	}{
		{"it fails", fails(errors.New("server error")), EndProvider, false, 1},
		{"it cannot be reached", fails(llm.ErrUnavailable), EndProvider, false, 1},
		{"it is busy", fails(llm.ErrRateLimited), EndProvider, false, 1},
		{"something else answers", fails(llm.ErrNotAnAIAnswer), EndProvider, false, 1},
		{"its reply is broken", fails(llm.ErrInvalidResponse), EndProvider, false, 1},
		{"the key is refused", fails(llm.ErrAuthFailed), EndRefused, false, 1},
		{"the account may not use it", fails(llm.ErrAccessDenied), EndRefused, false, 1},
		{"the account has no credit", fails(llm.ErrQuota), EndPlatformNoCredit, false, 1},
		{"the request is refused", fails(llm.ErrNotSupported), EndRefused, false, 1},
		{"the question is too long", fails(llm.ErrInputTooLarge), EndRefused, false, 1},
		{"the content is refused", fails(llm.ErrRefused), EndRefused, false, 1},
		{"the model is gone", fails(llm.ErrModelNotAvailable), EndModel, false, 1},
		{"no reply", silent, EndTimeout, false, 1},
		{"the client gives up waiting", fails(llm.ErrTimeout), EndTimeout, false, 1},
		{"nothing in the reply", says("", "stop"), EndUnreadable, false, 2},
		{"half a JSON once", then(good, says(`{"answer":"There a`, "stop")), none, true, 2},
		{"half a JSON", says(`{"answer":"There a`, "stop"), EndUnreadable, false, 2},
		{"an answer without an end", says(`{"answer":"`+strings.Repeat("and ", 50000), "length"), EndUnreadable, false, 2},
		{"an empty answer", says(`{"answer":"  "}`, "stop"), EndUnreadable, false, 2},
		{"an answer of markup only", says(`{"answer":"<b></b>"}`, "stop"), EndUnreadable, false, 2},
		{"prose", says("There are 56 open findings, "+marker, "stop"), EndUnreadable, false, 2},
		{"a tool that does not exist", says(`{"tool":"drop_table","args":{}}`, "stop"), EndTooManySteps, true, maxToolCalls + maxBadTurns},
		{"the same tool again and again", stats, EndTooManySteps, true, maxToolCalls + maxBadTurns},
		{"it fails after a tool", then(fails(llm.ErrUnavailable), stats), EndProvider, false, 2},
		{"it goes silent after a tool", then(silent, stats), EndTimeout, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			p := &scripted{replay: r.model, says: tc.says}
			r.org.p = p
			r.svc.callTimeout, r.svc.runTimeout = 100*time.Millisecond, 3*time.Second
			msg, reason := r.ask(t, context.Background(), "How many are open?")
			if reason != tc.reason {
				t.Errorf("reason %q, want %q", reason, tc.reason)
			}
			if p.calls > tc.calls || p.calls == 0 {
				t.Errorf("the provider was asked %d times, want at most %d", p.calls, tc.calls)
			}
			if taken := len(r.runs.asked[r.caller.TenantID+"/"+r.caller.UserID]); msg.Counted != tc.counted || (taken == 1) != tc.counted {
				t.Errorf("counted: said %v, stored %d, want %v", msg.Counted, taken, tc.counted)
			}
			// One question and one answer are stored, with nothing of the provider's.
			if len(r.repo.msgs) != 2 || strings.Contains(fmt.Sprintf("%+v %+v", msg, *r.repo.msgs[1]), marker) {
				t.Errorf("%d messages, answer %+v", len(r.repo.msgs), msg)
			}
			if tc.reason != none && (msg.Content != "" || msg.Status == assistantdom.StatusComplete) {
				t.Errorf("status %s content %.60q", msg.Status, msg.Content)
			}
			// The conversation goes on.
			r.org.p, r.model.turns = r.model, []func(string) string{answer("ok")}
			if m, reason := r.ask(t, context.Background(), "Still there?"); m.Content != "ok" {
				t.Errorf("the next question: %q %q", reason, m.Content)
			}
		})
	}
}

// Scenario 43: the connection is lost at each step. The run stops there, what
// was asked stays, and it counts only once the provider was asked.
func TestFailures_ConnectionLostAtEachStep(t *testing.T) {
	for _, tc := range []struct {
		name    string
		at      string
		counted bool
		calls   int
	}{
		{"before the provider is asked", "history", false, 0},
		{"while the provider writes", "model 0", true, 1},
		{"in a tool", "tool", true, 1},
		{"between the tool and the answer", "model 1", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			at := func(where string) {
				if where == tc.at {
					leave()
				}
			}
			r := newRig(t)
			r.repo.onList = func() { at("history") }
			r.who.onCall = func(*person) { at("tool") }
			r.model.turns = []func(string) string{
				func(string) string { at("model 0"); return `{"tool":"finding_stats","args":{}}` },
				func(string) string { at("model 1"); return `{"answer":"There are 56."}` },
			}
			msg, reason := r.ask(t, ctx, "How many are open?")
			taken := len(r.runs.asked[r.caller.TenantID+"/"+r.caller.UserID]) == 1
			if reason != EndCanceled || msg.Content != "" || msg.Counted != tc.counted || taken != tc.counted || len(r.model.sent) != tc.calls {
				t.Errorf("reason %q content %q counted %v (stored %v) calls %d", reason, msg.Content, msg.Counted, taken, len(r.model.sent))
			}
			if len(r.repo.msgs) != 2 || r.repo.msgs[0].Content != "How many are open?" || r.repo.msgs[1].Status != assistantdom.StatusCanceled {
				t.Errorf("stored %+v", r.repo.msgs)
			}
		})
	}
}
