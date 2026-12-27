package assistant

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/llm"
)

// A person waits as long as the organization's connection has for an answer, not
// 60 seconds; without a time of its own nothing changes.
func TestAsk_FollowsTheTimeForAnAnswer(t *testing.T) {
	for name, c := range map[string]struct{ chosen, call, run time.Duration }{
		"not chosen":  {0, callTimeout, RunTimeout},
		"shorter":     {20 * time.Second, callTimeout, RunTimeout},
		"one minute":  {time.Minute, 65 * time.Second, 130 * time.Second},
		"the longest": {llm.MaxAnswerTime, llm.MaxAnswerTime + answerRoom, MaxRunTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			p, err := llm.NewFactory(config.AITriageConfig{TimeoutSeconds: 60}).BuildPlatformProvider(llm.Spec{
				Provider: llm.ProviderAnthropicCompatible, Model: "m", BaseURL: "https://93.184.216.34/v1", AnswerTime: c.chosen})
			if err != nil {
				t.Fatal(err)
			}
			r.org.p = p
			run, err := r.svc.Begin(context.Background(), AskInput{Caller: r.caller, ConversationID: r.conv, Question: "q"}, r.who)
			if err != nil {
				t.Fatal(err)
			}
			defer run.end(context.Background())
			if run.callTime != c.call || run.Limit() != c.run {
				t.Errorf("one call %v, whole answer %v; want %v and %v", run.callTime, run.Limit(), c.call, c.run)
			}
		})
	}
}
