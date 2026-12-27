package aianalysis

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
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

// The second question of a run waits as long as the first, and leaves the last
// free place at the model to people when nobody asked for the run.
func TestAsking_SameForEveryQuestionOfARun(t *testing.T) {
	e := &BuiltinExecutor{cfg: ExecutorConfig{Timeout: 150 * time.Second}}
	p, err := llm.NewFactory(config.AITriageConfig{TimeoutSeconds: 60}).BuildPlatformProvider(llm.Spec{
		Provider: llm.ProviderOpenAICompatible, Model: "m", BaseURL: "https://93.184.216.34/v1", AnswerTime: 6 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for trigger, want := range map[aidom.Trigger]time.Duration{
		aidom.TriggerOnDemand: 390 * time.Second, aidom.TriggerSchedule: 390*time.Second + scheduledPlaceWait,
	} {
		if _, got := e.asking(t.Context(), trigger, p); got != want {
			t.Errorf("%s: %v, want %v", trigger, got, want)
		}
	}

	// All places but the last are taken; that one is kept for people.
	placed := llm.WithPlaces(answering{p}, llm.NewMemoryPlaces(), "c", llm.PlacesWithOneFree)
	for range llm.PlacesWithOneFree - 1 {
		_, leave, err := llm.Reserve(t.Context(), placed)
		if err != nil {
			t.Fatal(err)
		}
		defer leave()
	}
	for trigger, free := range map[aidom.Trigger]bool{aidom.TriggerOnDemand: true, aidom.TriggerSchedule: false} {
		short, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		ctx, _ := e.asking(short, trigger, placed)
		_, err := placed.Complete(ctx, llm.CompletionRequest{})
		cancel()
		if (err == nil) != free {
			t.Errorf("%s: got a place: %v, want %v (%v)", trigger, err == nil, free, err)
		}
	}
}

// answering is a provider that answers at once.
type answering struct{ llm.Provider }

func (answering) Complete(context.Context, llm.CompletionRequest) (*llm.CompletionResponse, error) {
	return &llm.CompletionResponse{Content: "{}"}, nil
}
