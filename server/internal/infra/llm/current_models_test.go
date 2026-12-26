package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type replies struct {
	sent []map[string]any
	next []string // "<status> <body>"
}

func (r *replies) RoundTrip(req *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	var body map[string]any
	if err := json.Unmarshal(b, &body); err != nil {
		return nil, err
	}
	r.sent = append(r.sent, body)
	status, text, _ := strings.Cut(r.next[len(r.sent)-1], " ")
	code := map[string]int{"200": 200, "400": 400, "404": 404, "429": 429, "529": 529}[status]
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(text)), Request: req}, nil
}

const claudeOK = `200 {"content":[{"type":"thinking","thinking":"…"},{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":7}}`

// Current Claude models refuse a request with a temperature, and think before
// they answer within the same token limit.
func TestClaude_RequestFitsCurrentModels(t *testing.T) {
	r := &replies{next: []string{claudeOK}}
	p := &ClaudeProvider{apiKey: "k", model: defaultClaudeModel, httpClient: &http.Client{Transport: r}}
	res, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: "q", MaxTokens: 2000, Temperature: 0.1})
	if err != nil || res.Content != "hello" {
		t.Fatalf("%+v %v", res, err)
	}
	if _, ok := r.sent[0]["temperature"]; ok {
		t.Error("a temperature is sent")
	}
	if got := r.sent[0]["max_tokens"].(float64); got <= 2000 {
		t.Errorf("no room to think: %v", got)
	}
}

func TestClaude_TriesAgainWithTheWholeRequest(t *testing.T) {
	r := &replies{next: []string{`429 {}`, `529 {}`, claudeOK}}
	p := &ClaudeProvider{apiKey: "k", model: "m", httpClient: &http.Client{Transport: r}, maxRetries: 2, retryWait: time.Millisecond}
	res, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: "q"})
	if err != nil || res.Content != "hello" || len(r.sent) != 3 || r.sent[2]["model"] != "m" {
		t.Fatalf("%+v %v after %d", res, err, len(r.sent))
	}
}

const openAIOK = `200 {"choices":[{"message":{"content":"hello"}}],"usage":{"prompt_tokens":5,"completion_tokens":7}}`

// A model that has no temperature or takes max_completion_tokens says which
// parameter it refuses: the request is sent again without it.
func TestOpenAI_FollowsTheParametersAModelTakes(t *testing.T) {
	refuse := func(param string) string {
		return `400 {"error":{"message":"Unsupported parameter","type":"invalid_request_error","param":"` + param + `"}}`
	}
	r := &replies{next: []string{refuse("max_tokens"), refuse("temperature"), openAIOK}}
	p := &OpenAIProvider{endpoint: "https://ai.example.com", apiKey: "k", model: "m", httpClient: &http.Client{Transport: r}}
	res, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: "q", MaxTokens: 100, Temperature: 0.1})
	if err != nil || res.Content != "hello" {
		t.Fatalf("%+v %v", res, err)
	}
	last := r.sent[2]
	if _, ok := last["temperature"]; ok || last["max_tokens"] != nil || last["max_completion_tokens"] == nil {
		t.Errorf("%v", last)
	}
	// Any other refusal is final.
	r = &replies{next: []string{refuse("model")}}
	p.httpClient = &http.Client{Transport: r}
	if _, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: "q"}); err == nil || len(r.sent) != 1 {
		t.Errorf("%v after %d", err, len(r.sent))
	}
	// The same refusal twice ends as well.
	r = &replies{next: []string{refuse("temperature"), refuse("temperature")}}
	p.httpClient = &http.Client{Transport: r}
	if _, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: "q"}); err == nil || len(r.sent) != 2 {
		t.Errorf("%v after %d", err, len(r.sent))
	}
}

// A cut answer is marked, a refused one is an error that still says what it
// cost, and a model the provider does not have is told apart from an outage.
func TestProviders_SayWhyThereIsNoAnswer(t *testing.T) {
	claude := func(r *replies) Provider {
		return &ClaudeProvider{apiKey: "k", model: "old-model", httpClient: &http.Client{Transport: r}}
	}
	openAI := func(name string) func(r *replies) Provider {
		return func(r *replies) Provider {
			return &OpenAIProvider{name: name, endpoint: "https://ai.example.com", apiKey: "k", model: "old-model", httpClient: &http.Client{Transport: r}}
		}
	}
	gemini := func(r *replies) Provider {
		return &GeminiProvider{apiKey: "k", model: "old-model", httpClient: &http.Client{Transport: r}}
	}
	for name, tc := range map[string]struct {
		p     func(*replies) Provider
		reply string
		cut   bool
		err   error
	}{
		"claude cut":                 {claude, `200 {"content":[{"type":"text","text":"{\"a\":"}],"stop_reason":"max_tokens","usage":{"output_tokens":7}}`, true, nil},
		"claude cut, no text":        {claude, `200 {"content":[],"stop_reason":"max_tokens","usage":{"output_tokens":7}}`, true, nil},
		"claude window full":         {claude, `200 {"content":[],"stop_reason":"model_context_window_exceeded","usage":{"output_tokens":7}}`, true, nil},
		"claude refuses":             {claude, `200 {"content":[{"type":"text","text":"half"}],"stop_reason":"refusal","usage":{"output_tokens":7}}`, false, ErrRefused},
		"claude model gone":          {claude, `404 {"type":"error","error":{"type":"not_found_error","message":"model: old-model"}}`, false, ErrModelNotAvailable},
		"openai cut":                 {openAI(""), `200 {"choices":[{"message":{"content":"x"},"finish_reason":"length"}],"usage":{"completion_tokens":7,"total_tokens":7}}`, true, nil},
		"openai filters":             {openAI(""), `200 {"choices":[{"message":{"content":"x"},"finish_reason":"content_filter"}],"usage":{"completion_tokens":7,"total_tokens":7}}`, false, ErrRefused},
		"openai refuses":             {openAI(""), `200 {"choices":[{"message":{"content":"","refusal":"No."},"finish_reason":"stop"}],"usage":{"completion_tokens":7,"total_tokens":7}}`, false, ErrRefused},
		"openai model gone":          {openAI(""), `404 {"error":{"message":"The model does not exist","code":"model_not_found"}}`, false, ErrModelNotAvailable},
		"own server, no model":       {openAI(ProviderOpenAICompatible), `404 {"error":{"message":"model \"old-model\" not found, try pulling it first"}}`, false, ErrModelNotAvailable},
		"gemini cut":                 {gemini, `200 {"candidates":[{"content":{"parts":[{"text":"x"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"totalTokenCount":7}}`, true, nil},
		"gemini blocks":              {gemini, `200 {"candidates":[{"finishReason":"PROHIBITED_CONTENT"}],"usageMetadata":{"totalTokenCount":7}}`, false, ErrRefused},
		"gemini blocks the question": {gemini, `200 {"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"totalTokenCount":7}}`, false, ErrRefused},
		"gemini model gone":          {gemini, `404 {"error":{"code":404,"message":"models/old-model is not found","status":"NOT_FOUND"}}`, false, ErrModelNotAvailable},
	} {
		res, err := tc.p(&replies{next: []string{tc.reply}}).Complete(context.Background(), CompletionRequest{UserPrompt: "q"})
		if !errors.Is(err, tc.err) || (tc.err == nil && err != nil) {
			t.Errorf("%s: %v", name, err)
		}
		if tc.cut && !res.Cut() {
			t.Errorf("%s: not marked as cut: %+v", name, res)
		}
		if tc.err != ErrModelNotAvailable && (res == nil || res.TotalTokens != 7) {
			t.Errorf("%s: the tokens are lost: %+v", name, res)
		}
	}
	// A wrong path on an own server is not a missing model.
	p := openAI(ProviderOpenAICompatible)(&replies{next: []string{`404 {"detail":"Not Found"}`}})
	if _, err := p.Complete(context.Background(), CompletionRequest{UserPrompt: "q"}); err == nil || errors.Is(err, ErrModelNotAvailable) {
		t.Errorf("%v", err)
	}
	if (&CompletionResponse{StopReason: "end_turn"}).Cut() || (*CompletionResponse)(nil).Cut() {
		t.Error("a whole answer is cut")
	}
}

// One byte more than is read, and no part of the answer is used.
func TestCut_AnAnswerThatIsTooLong(t *testing.T) {
	for more, want := range map[int]bool{-1: false, 0: false, 1: true} {
		r := &CompletionResponse{StopReason: "end_turn", Content: strings.Repeat("a", MaxAnswer+more)}
		if r.Cut() != want {
			t.Errorf("%d bytes: cut %v", len(r.Content), r.Cut())
		}
	}
}
