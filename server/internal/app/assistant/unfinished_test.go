package assistant

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
)

// unfinished answers with fixed replies that were cut or declined.
type unfinished struct {
	*replay
	res   llm.CompletionResponse
	err   error
	calls int
}

func (u *unfinished) Complete(context.Context, llm.CompletionRequest) (*llm.CompletionResponse, error) {
	u.calls++
	res := u.res
	return &res, u.err
}

// An answer cut at the token limit is asked for again and never shown, also
// when what is there reads as whole; a declined one ends the run. Both are paid.
func TestRun_AnUnfinishedAnswerIsNotShown(t *testing.T) {
	for name, tc := range map[string]struct {
		stop   string
		err    error
		calls  int
		reason string
	}{
		"cut":      {stop: "max_tokens", calls: maxBadTurns, reason: EndUnreadable},
		"declined": {stop: "refusal", err: llm.ErrRefused, calls: 1, reason: EndProvider},
	} {
		r := newRig(t, answer("x"))
		m := &unfinished{replay: r.model, err: tc.err,
			res: llm.CompletionResponse{Content: `{"answer":"Nothing is open."}`, StopReason: tc.stop, PromptTokens: 100, CompletionTokens: 10}}
		r.org.p = m
		msg, reason := r.ask(t, context.Background(), "What is open?")
		if reason != tc.reason || msg.Content != "" || msg.Status != assistantdom.StatusFailed || m.calls != tc.calls {
			t.Errorf("%s: %q after %d calls: %+v", name, reason, m.calls, msg)
		}
		if r.budget.recorded != 110*tc.calls {
			t.Errorf("%s: %d tokens counted for %d calls", name, r.budget.recorded, m.calls)
		}
	}
}
