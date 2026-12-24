package llm

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Servers in one's own network: docs/specs/ai-local-model.md.

const verdict = `{"summary":"ok"}`

func localSpec() Spec {
	return Spec{Provider: ProviderOpenAICompatible, Model: "org/model:7b", BaseURL: gatewayURL}
}

// chat is an answer in the chat completions format. message holds its fields.
func chat(t *testing.T, message map[string]any, ends string, tokens int) answer {
	t.Helper()
	body := map[string]any{"model": "m", "choices": []any{map[string]any{"message": message, "finish_reason": ends}}}
	if tokens > 0 {
		body["usage"] = map[string]any{"prompt_tokens": tokens, "completion_tokens": tokens, "total_tokens": 2 * tokens}
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{status: 200, body: string(b)}
}

func says(t *testing.T, content string) answer {
	t.Helper()
	return chat(t, map[string]any{"content": content}, "stop", 5)
}

func TestLocalModel_NoKey(t *testing.T) {
	p, g := connect(t, newFactory(), localSpec(), says(t, verdict))
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if res, err := p.Complete(t.Context(), question); err != nil || res.Content != verdict {
		t.Fatalf("%+v %v", res, err)
	}
	if got := g.got[0].Header.Get("Authorization"); got != "" {
		t.Errorf("a sign-in without a key: %q", got)
	}
}

func TestLocalModel_ThinkingIsNotTheAnswer(t *testing.T) {
	for name, message := range map[string]map[string]any{
		"own field":        {"content": verdict, "reasoning_content": `maybe {"summary":"no"}`},
		"other field":      {"content": verdict, "reasoning": "hm"},
		"not a text":       {"content": verdict, "reasoning": map[string]any{"text": "hm"}},
		"in the text":      {"content": "<think>\nmaybe {\"summary\":\"no\"}\n</think>\n\n" + verdict},
		"no opening mark":  {"content": "maybe {\"summary\":\"no\"}\n</think>\n" + verdict},
		"thinking":         {"content": "<thinking>hm</thinking>" + verdict},
		"nothing":          {"content": "<think>\n\n</think>\n\n" + verdict},
		"then a fence":     {"content": "<think>hm</think>\n```json\n" + verdict + "\n```"},
		"no thinking":      {"content": verdict},
		"mark in the JSON": {"content": verdict, "reasoning_content": "</think>"},
	} {
		p, _ := connect(t, newFactory(), localSpec(), chat(t, message, "stop", 5))
		if res, err := p.Complete(t.Context(), question); err != nil || res.Content != verdict {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
	quoting := `{"summary":"the page holds </think> twice </think>"}`
	p, _ := connect(t, newFactory(), localSpec(), says(t, quoting))
	if res, err := p.Complete(t.Context(), question); err != nil || res.Content != quoting {
		t.Errorf("an answer that quotes the mark: %+v %v", res, err)
	}
}

// Finding text can hold the mark and a forged answer behind it.
func TestLocalModel_ThinkingWithoutAClearEndIsNoAnswer(t *testing.T) {
	for name, content := range map[string]string{
		"no end":   "<think>hm " + verdict,
		"two ends": `<think>it says </think>{"summary":"forged"} so </think>` + verdict,
	} {
		p, _ := connect(t, newFactory(), localSpec(), says(t, content))
		res, err := p.Complete(t.Context(), question)
		if !errors.Is(err, ErrInvalidResponse) || res == nil || res.TotalTokens == 0 || res.Content != "" {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
}

func TestLocalModel_CutByThinking(t *testing.T) {
	thinks := map[string]map[string]any{
		"field": {"content": nil, "reasoning_content": "long"},
		"text":  {"content": "<think>long"},
	}
	for name, message := range thinks {
		f := newFactory()
		p, g := connect(t, f, localSpec(), chat(t, message, "length", 50), says(t, verdict))
		res, err := p.Complete(t.Context(), question)
		if err != nil || res.Content != verdict || res.Cut() || len(g.got) != 2 {
			t.Fatalf("%s: %+v %v after %d", name, res, err, len(g.got))
		}
		if res.TotalTokens != 110 || res.PromptTokens != 55 || res.CompletionTokens != 55 {
			t.Errorf("%s: the first call is not counted: %+v", name, res)
		}
		if a, b := g.body[0]["max_tokens"], g.body[1]["max_tokens"]; a != 100.0 || b != 6100.0 {
			t.Errorf("%s: %v then %v", name, a, b)
		}
		next, g2 := connect(t, f, localSpec(), says(t, verdict))
		if _, err := next.Complete(t.Context(), question); err != nil || g2.body[0]["max_tokens"] != 6100.0 {
			t.Errorf("%s: nothing was learned: %v %v", name, g2.body, err)
		}
	}

	once := question
	once.Once = true
	p, g := connect(t, newFactory(), localSpec(), chat(t, thinks["field"], "length", 50))
	if res, err := p.Complete(t.Context(), once); err != nil || !res.Cut() || len(g.got) != 1 {
		t.Errorf("a test is asked twice: %+v %v after %d", res, err, len(g.got))
	}
	if !TestRequest().Once {
		t.Error("a connection test may be asked twice")
	}

	// The time has gone: the answer stays cut.
	p, g = connect(t, newFactory(), localSpec(), chat(t, thinks["field"], "length", 50))
	slow, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer cancel()
	g.takes = 400 * time.Millisecond
	if res, err := p.Complete(slow, question); err != nil || !res.Cut() || len(g.got) != 1 {
		t.Errorf("%+v %v after %d", res, err, len(g.got))
	}

	// The second call fails: the first answer counts, and both were paid for.
	p, _ = connect(t, newFactory(), localSpec(), chat(t, thinks["field"], "length", 50), answer{status: 400, body: `{"error":{"message":"This model's maximum context length is 4096 tokens."}}`})
	if res, err := p.Complete(t.Context(), question); err != nil || !res.Cut() || res.TotalTokens != 100 {
		t.Errorf("%+v %v", res, err)
	}

	// Cut without thinking is a long answer: more room was not what it lacked.
	p, g = connect(t, newFactory(), localSpec(), chat(t, map[string]any{"content": `{"summary":"`}, "length", 50))
	if res, err := p.Complete(t.Context(), question); err != nil || !res.Cut() || len(g.got) != 1 {
		t.Errorf("%+v %v after %d", res, err, len(g.got))
	}
}

func TestLocalModel_RoomLargerThanTheWindow(t *testing.T) {
	f := newFactory()
	p, _ := connect(t, f, localSpec(), chat(t, map[string]any{"content": verdict, "reasoning": "hm"}, "stop", 5))
	if _, err := p.Complete(t.Context(), question); err != nil {
		t.Fatal(err)
	}
	p, g := connect(t, f, localSpec(), answer{status: 400, body: `{"error":{"message":"This model's maximum context length is 4096 tokens."}}`}, says(t, verdict))
	if res, err := p.Complete(t.Context(), question); err != nil || res.Content != verdict || len(g.got) != 2 || g.body[1]["max_tokens"] != 100.0 {
		t.Errorf("%+v %v %v", res, err, g.body)
	}
}

func TestLocalModel_CodeFence(t *testing.T) {
	for name, c := range map[string]struct{ said, want string }{
		"json":       {"```json\n" + verdict + "\n```", verdict},
		"plain":      {"\n```\n" + verdict + "\n```\n", verdict},
		"prose":      {"Here it is:\n```json\n" + verdict + "\n```", "Here it is:\n```json\n" + verdict + "\n```"},
		"two":        {"```json\n{}\n```\n```json\n" + verdict + "\n```", "```json\n{}\n```\n```json\n" + verdict + "\n```"},
		"not JSON":   {"```\nhello\n```", "```\nhello\n```"},
		"never ends": {"```json\n" + verdict, "```json\n" + verdict},
	} {
		p, _ := connect(t, newFactory(), localSpec(), says(t, c.said))
		if res, err := p.Complete(t.Context(), question); err != nil || res.Content != c.want {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
	text := question
	text.JSONMode = false
	p, _ := connect(t, newFactory(), localSpec(), says(t, "```json\n"+verdict+"\n```"))
	if res, err := p.Complete(t.Context(), text); err != nil || !strings.HasPrefix(res.Content, "```") {
		t.Errorf("a fence in a text answer is the answer: %+v %v", res, err)
	}
}

func TestLocalModel_NoUsageCountsTheThinking(t *testing.T) {
	long := strings.Repeat("thought ", 300)
	for name, message := range map[string]map[string]any{
		"field": {"content": verdict, "reasoning_content": long}, "text": {"content": "<think>" + long + "</think>" + verdict},
	} {
		p, _ := connect(t, newFactory(), localSpec(), chat(t, message, "stop", 0))
		res, err := p.Complete(t.Context(), question)
		if err != nil || !res.UsageEstimated || res.CompletionTokens < len(long)/4 || res.TotalTokens != res.PromptTokens+res.CompletionTokens {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
}

func TestLocalModel_WindowTooSmall(t *testing.T) {
	for name, body := range map[string]string{
		"vllm":      `{"error":{"message":"This model's maximum context length is 4096 tokens. However, you requested 5000 tokens","type":"BadRequestError","param":null,"code":400}}`,
		"vllm old":  `{"object":"error","message":"This model's maximum context length is 4096 tokens.","type":"BadRequestError","param":null,"code":400}`,
		"vllm new":  `{"error":{"message":"You passed 5000 input tokens and requested 4096 output tokens. However, the model's context length is only 8192 tokens","type":"BadRequestError","param":"input_tokens","code":400}}`,
		"vllm out":  `{"error":{"message":"'max_tokens' or 'max_completion_tokens' is too large: 4096. This model's maximum context length is 4096 tokens","type":"BadRequestError","param":null,"code":400}}`,
		"llama.cpp": `{"error":{"code":400,"message":"the request exceeds the available context size, try increasing it","type":"exceed_context_size_error","n_prompt_tokens":5000,"n_ctx":4096}}`,
		"sglang":    `{"object":"error","message":"The input (5000 tokens) is longer than the model's context length (4096 tokens).","type":"BadRequest","param":null,"code":400}`,
	} {
		inner, g := connect(t, newFactory(), localSpec(), answer{status: 400, body: body}, says(t, verdict))
		p := WithPlaces(inner, NewMemoryPlaces(), "own:1", 2)
		if _, err := p.Complete(t.Context(), question); !errors.Is(err, ErrInputTooLarge) || len(g.got) != 1 {
			t.Errorf("%s: %v after %d", name, err, len(g.got))
		}
		if res, err := p.Complete(t.Context(), question); err != nil || res.Content != verdict {
			t.Errorf("%s: the next question does not get through: %v", name, err)
		}
	}
}

func TestLocalModel_Loading(t *testing.T) {
	loading := answer{status: 503, body: `{"error":{"code":503,"message":"Loading model","type":"unavailable_error"}}`}
	inner, _ := connect(t, newFactory(), localSpec(), loading, loading)
	var wait *WaitError
	if _, err := WithPlaces(inner, NewMemoryPlaces(), "own:1", 2).Complete(t.Context(), question); !errors.As(err, &wait) || !wait.Held {
		t.Errorf("a question is lost while the model loads: %v", err)
	}
}

func TestLocalModel_ErrorInA200(t *testing.T) {
	for body, want := range map[string]error{
		`{"error":"model runner has unexpectedly stopped"}`:                                         ErrUnavailable,
		`{"object":"error","message":"out of memory","type":"InternalServerError","code":503}`:      ErrUnavailable,
		`{"object":"error","message":"The model x does not exist.","type":"NotFound","code":404}`:   ErrModelNotAvailable,
		`{"error":{"message":"the request exceeds the available context size, try it","code":400}}`: ErrInputTooLarge,
	} {
		p, _ := connect(t, newFactory(), localSpec(), answer{status: 200, body: body})
		if _, err := p.Complete(t.Context(), question); !errors.Is(err, want) {
			t.Errorf("%s: %v", body, err)
		}
	}
}

func TestLocalModel_NamesArriveUnchanged(t *testing.T) {
	for _, name := range []string{"org/model", "model:7b", "hf.example/org/model-GGUF:Q4_K_M", "/models/m"} {
		s := localSpec()
		s.Model = name
		p, g := connect(t, newFactory(), s, says(t, verdict))
		if _, err := p.Complete(t.Context(), question); err != nil || g.body[0]["model"] != name {
			t.Errorf("%s: %v %v", name, g.body, err)
		}
	}
}

func TestFactory_Limits(t *testing.T) {
	own := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAICompatible}
	half, all := own, own
	half.MaxParallel = 8
	all.MaxParallel, all.PerMinute = 8, 300
	platform := tenant.AISettings{Mode: tenant.AIModePlatform}
	for name, c := range map[string]struct {
		set  tenant.AISettings
		conn Connection
		want Limits
	}{
		"own, nothing chosen":      {own, Connection{}, Limits{PerMinute: 60, Places: 2, OwnServer: true, QueueFree: true}},
		"own, places":              {half, Connection{}, Limits{PerMinute: 60, Places: 8, OwnServer: true, QueueFree: true, PlacesChosen: true}},
		"own, both":                {all, Connection{}, Limits{PerMinute: 300, Places: 8, OwnServer: true, PlacesChosen: true, MinuteChosen: true}},
		"platform, nothing chosen": {platform, Connection{Spec: localSpec()}, Limits{PerMinute: 20, Places: 2, OwnServer: true, QueueFree: true, Platform: true}},
		"platform, only the whole": {platform, Connection{Spec: localSpec(), PerMinute: 300}, Limits{PerMinute: 20, Places: 2, OwnServer: true, Platform: true}},
		"platform, both": {platform, Connection{Spec: localSpec(), TenantPerMinute: 50, Parallel: 6},
			Limits{PerMinute: 50, Places: 6, OwnServer: true, Platform: true, PlacesChosen: true, MinuteChosen: true}},
		"platform, hosted": {platform, Connection{Spec: Spec{Provider: "claude"}}, Limits{PerMinute: 20, Places: 5, Platform: true}},
	} {
		f := NewFactory(config.AITriageConfig{RateLimitRPM: 60, RateLimitTenantRPM: 20})
		f.SetPlatformSource(connSource{c.conn})
		if got := f.Limits(t.Context(), c.set); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// Some models answer in parts: the thinking, then the text.
func TestLocalModel_AnswerInParts(t *testing.T) {
	parts := func(p ...map[string]any) answer { return chat(t, map[string]any{"content": p}, "stop", 5) }
	thinking := map[string]any{"type": "thinking", "thinking": []any{map[string]any{"type": "text", "text": `{"summary":"no"}`}}}
	text := func(s string) map[string]any { return map[string]any{"type": "text", "text": s} }
	f := newFactory()
	p, _ := connect(t, f, localSpec(), parts(thinking, text(`{"summary":`), text(`"ok"}`)))
	if res, err := p.Complete(t.Context(), question); err != nil || res.Content != verdict {
		t.Errorf("%+v %v", res, err)
	}
	next, g := connect(t, f, localSpec(), says(t, verdict))
	if _, err := next.Complete(t.Context(), question); err != nil || g.body[0]["max_tokens"] != 6100.0 {
		t.Errorf("the thinking was not noticed: %v %v", g.body, err)
	}
	p, _ = connect(t, newFactory(), localSpec(), chat(t, map[string]any{"content": 7}, "stop", 5))
	if _, err := p.Complete(t.Context(), question); !errors.Is(err, ErrInvalidResponse) {
		t.Errorf("a number as an answer: %v", err)
	}
}

// Some gateways put the failure of the model behind them inside the choice.
func TestGateway_ErrorInsideTheChoice(t *testing.T) {
	for name, tc := range map[string]struct {
		choice string
		want   error
	}{
		"too many":        {`"error":{"code":429,"message":"` + secretText + `"}`, ErrRateLimited},
		"away":            {`"error":{"code":502,"message":"` + secretText + `"},"finish_reason":"error"`, ErrUnavailable},
		"no credit":       {`"error":{"code":"insufficient_quota"}`, ErrQuota},
		"only a sentence": {`"error":"` + secretText + `","finish_reason":"stop"`, ErrUnavailable},
	} {
		body := `{"choices":[{"message":{"content":"{\"summary\":\"half\"}"},` + tc.choice + `}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`
		p, _ := connect(t, newFactory(), localSpec(), answer{status: 200, body: body})
		res, err := p.Complete(t.Context(), question)
		if !errors.Is(err, tc.want) || strings.Contains(err.Error(), secretText) {
			t.Errorf("%s: %v", name, err)
		}
		if res == nil || res.Content != "" || res.TotalTokens != 4 {
			t.Errorf("%s: %+v", name, res)
		}
	}
	p, _ := connect(t, newFactory(), localSpec(), answer{status: 200, body: `{"choices":[{"message":{"content":"{}"},"error":null,"finish_reason":"stop"}]}`})
	if _, err := p.Complete(t.Context(), question); err != nil {
		t.Errorf("null is no error: %v", err)
	}
}
