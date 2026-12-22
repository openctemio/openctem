package llm

import (
	"context"
	"encoding/json"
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
	code := map[string]int{"200": 200, "400": 400, "429": 429, "529": 529}[status]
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
