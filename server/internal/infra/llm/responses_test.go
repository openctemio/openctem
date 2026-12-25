package llm

import (
	"errors"
	"testing"
)

var responsesSpec = Spec{Provider: ProviderOpenAIResponses, Model: "m", BaseURL: gatewayURL}

// Without "store": false the provider keeps the question and the answer.
func TestResponses_WhatIsSent(t *testing.T) {
	p, g := connect(t, newFactory(), responsesSpec, answer{status: 200, body: formats["responses"].ok})
	res, err := p.Complete(t.Context(), question)
	if err != nil || res.Model != "m-1" || res.PromptTokens != 5 || res.CompletionTokens != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	b := g.body[0]
	if store, there := b["store"]; !there || store != false {
		t.Errorf("store is %v", b["store"])
	}
	in, _ := b["input"].([]any)
	if len(in) != 2 {
		t.Fatalf("input %v", b["input"])
	}
	first, second := in[0].(map[string]any), in[1].(map[string]any)
	if first["role"] != "system" || first["content"] != question.SystemPrompt || second["role"] != "user" || second["content"] != question.UserPrompt {
		t.Errorf("our instructions and the evidence are not apart: %v", in)
	}
	if n, _ := b["max_output_tokens"].(float64); int(n) != question.MaxTokens+thinkingTokens {
		t.Errorf("max_output_tokens %v", b["max_output_tokens"])
	}
	if f, _ := b["text"].(map[string]any)["format"].(map[string]any); f["type"] != "json_object" {
		t.Errorf("text %v", b["text"])
	}
	for _, k := range []string{"messages", "max_tokens", "response_format", "tools", "background", "previous_response_id"} {
		if _, there := b[k]; there {
			t.Errorf("%s is sent", k)
		}
	}
}

func TestResponses_OnlyAWholeAnswerCounts(t *testing.T) {
	const (
		text  = `"output":[{"type":"message","content":[{"type":"output_text","text":"half"}]}]`
		usage = `"usage":{"input_tokens":5,"output_tokens":2,"total_tokens":7}`
	)
	for name, tc := range map[string]struct {
		body string
		want error
		cut  bool
	}{
		"completed":            {`{"status":"completed",` + text + `,` + usage + `}`, nil, false},
		"no status":            {`{` + text + `,` + usage + `}`, nil, false},
		"cut":                  {`{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},` + text + `,` + usage + `}`, nil, true},
		"filtered":             {`{"status":"incomplete","incomplete_details":{"reason":"content_filter"},` + text + `,` + usage + `}`, ErrRefused, false},
		"another reason":       {`{"status":"incomplete","incomplete_details":{"reason":"brand_new"},` + text + `,` + usage + `}`, ErrInvalidResponse, false},
		"no reason":            {`{"status":"incomplete",` + text + `,` + usage + `}`, ErrInvalidResponse, false},
		"queued":               {`{"status":"queued","output":[],` + usage + `}`, ErrInvalidResponse, false},
		"cancelled":            {`{"status":"cancelled",` + text + `,` + usage + `}`, ErrInvalidResponse, false}, //nolint:misspell // the word of the API
		"failed, nothing said": {`{"status":"failed","output":[],` + usage + `}`, ErrUnavailable, false},
		"refused":              {`{"status":"completed","output":[{"type":"message","content":[{"type":"refusal","refusal":"no"}]}],` + usage + `}`, ErrRefused, false},
		"no output":            {`{"status":"completed",` + usage + `}`, ErrInvalidResponse, false},
		"another format":       {`{"choices":[{"message":{"content":"x"}}],` + usage + `}`, ErrInvalidResponse, false},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := connect(t, newFactory(), responsesSpec, answer{status: 200, body: tc.body})
			res, err := p.Complete(t.Context(), question)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			if res == nil || res.TotalTokens != 7 {
				t.Errorf("the tokens are lost: %+v", res)
			}
			if res.Cut() != tc.cut {
				t.Errorf("cut %v", res.Cut())
			}
		})
	}
}

// What the model says on the way to its answer is not part of it.
func TestResponses_CommentaryIsNotTheAnswer(t *testing.T) {
	p, _ := connect(t, newFactory(), responsesSpec, answer{status: 200, body: `{"status":"completed","output":[` +
		`{"type":"message","phase":"commentary","content":[{"type":"output_text","text":"let me look"}]},` +
		`{"type":"message","phase":"final_answer","content":[{"type":"output_text","text":"{\"a\""},{"type":"output_text","text":":1}"}]}]}`})
	if res, err := p.Complete(t.Context(), question); err != nil || res.Content != `{"a":1}` {
		t.Errorf("%+v %v", res, err)
	}
}

func TestResponses_WhatIsLeftOutAndWhatNever(t *testing.T) {
	ok := answer{status: 200, body: formats["responses"].ok}
	refuse := func(param, message string) answer {
		return answer{status: 400, body: `{"error":{"message":"` + message + `","type":"invalid_request_error","param":` + param + `}}`}
	}
	f := newFactory()
	p, g := connect(t, f, responsesSpec, refuse(`"temperature"`, "Unsupported parameter"), refuse(`"text.format"`, "Unsupported"), ok)
	res, err := p.Complete(t.Context(), question)
	if err != nil || len(g.got) != 3 || !res.FormatRefused {
		t.Fatalf("%+v %v after %d", res, err, len(g.got))
	}
	last := g.body[2]
	if last["temperature"] != nil || last["text"] != nil || last["store"] != false || len(last["input"].([]any)) != 2 {
		t.Errorf("sent at last: %v", last)
	}
	next, g2 := connect(t, f, responsesSpec, ok)
	if _, err := next.Complete(t.Context(), question); err != nil || len(g2.got) != 1 || g2.body[0]["text"] != nil {
		t.Errorf("learned nothing: %v after %d", err, len(g2.got))
	}

	for name, a := range map[string]answer{
		"store":            refuse(`"store"`, "Unknown parameter"),
		"store, in text":   refuse(`null`, "store is not supported"),
		"our instructions": refuse(`"input[0].role"`, "system is not supported"),
		"the limit":        refuse(`"max_output_tokens"`, "Unsupported parameter"),
	} {
		p, g := connect(t, newFactory(), responsesSpec, a)
		if _, err := p.Complete(t.Context(), question); !errors.Is(err, ErrNotSupported) || len(g.got) != 1 {
			t.Errorf("%s: %v after %d", name, err, len(g.got))
		}
	}
}

// A failed answer comes with status 200 and a code in words.
func TestGateway_ErrorInsideAnAnswerByItsCode(t *testing.T) {
	for code, want := range map[string]error{
		"rate_limit_exceeded": ErrRateLimited, "insufficient_quota": ErrQuota, "content_filter": ErrRefused,
		"server_error": ErrUnavailable, "brand_new": ErrUnavailable,
	} {
		for format, f := range formats {
			p, g := connect(t, newFactory(), Spec{Provider: f.kind, Model: "m", BaseURL: gatewayURL},
				answer{status: 200, body: `{"status":"failed","error":{"code":"` + code + `","message":"` + secretText + `"}}`})
			if res, err := p.Complete(t.Context(), question); !errors.Is(err, want) || res == nil || res.TotalTokens == 0 || len(g.got) != 1 {
				t.Errorf("%s %s: %+v %v after %d, want %v", format, code, res, err, len(g.got), want)
			}
		}
	}
}
