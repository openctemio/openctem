package aianalysis

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/llm"
)

// A run waits as long as its connection has for an answer.
func TestCallTime_FollowsTheConnection(t *testing.T) {
	e := &BuiltinExecutor{cfg: ExecutorConfig{Timeout: 150 * time.Second}}
	for chosen, want := range map[time.Duration]time.Duration{
		0: 150 * time.Second, time.Minute: 150 * time.Second, 6 * time.Minute: 390 * time.Second,
	} {
		p, err := llm.NewFactory(config.AITriageConfig{TimeoutSeconds: 60}).BuildPlatformProvider(llm.Spec{
			Provider: llm.ProviderOpenAICompatible, Model: "m", BaseURL: "https://93.184.216.34/v1", AnswerTime: chosen})
		if err != nil {
			t.Fatal(err)
		}
		if got := e.callTime(p); got != want {
			t.Errorf("chosen %v: the run waits %v, want %v", chosen, got, want)
		}
	}
}
