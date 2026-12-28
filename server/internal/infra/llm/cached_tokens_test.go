package llm

import (
	"strings"
	"testing"
)

// The cached part of the usage: docs/specs/ai-cached-tokens.md.

const unknown = -1

func part(n *int) int {
	if n == nil {
		return unknown
	}
	return *n
}

// Scenarios 1 to 4.
func TestCachedTokens(t *testing.T) {
	for name, tc := range map[string]struct {
		format, usage        string
		input, read, written int
	}{
		"chat":                  {"openai", `{"prompt_tokens":2989,"completion_tokens":2,"total_tokens":2991,"prompt_tokens_details":{"cached_tokens":2944,"cache_write_tokens":40}}`, 2989, 2944, 40},
		"chat, other name":      {"openai", `{"prompt_tokens":100,"completion_tokens":2,"total_tokens":102,"prompt_cache_hit_tokens":64,"prompt_cache_miss_tokens":36}`, 100, 64, unknown},
		"chat, zero":            {"openai", `{"prompt_tokens":100,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":0}}`, 100, 0, unknown},
		"chat, null":            {"openai", `{"prompt_tokens":100,"completion_tokens":2,"prompt_tokens_details":null}`, 100, unknown, unknown},
		"chat, not said":        {"openai", `{"prompt_tokens":100,"completion_tokens":2}`, 100, unknown, unknown},
		"chat, larger than all": {"openai", `{"prompt_tokens":100,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":101,"cache_write_tokens":7}}`, 100, unknown, 7},
		"chat, together larger": {"openai", `{"prompt_tokens":100,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":60,"cache_write_tokens":60}}`, 100, unknown, unknown},
		"chat, below zero":      {"openai", `{"prompt_tokens":100,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":-3}}`, 100, unknown, unknown},
		"chat, a text":          {"openai", `{"prompt_tokens":100,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":"many","cache_write_tokens":1.5}}`, 100, unknown, unknown},
		"chat, a list":          {"openai", `{"prompt_tokens":100,"completion_tokens":2,"prompt_tokens_details":[1]}`, 100, unknown, unknown},
		"chat, estimated":       {"openai", `{"prompt_tokens":0,"completion_tokens":0,"prompt_tokens_details":{"cached_tokens":0}}`, unknown, unknown, unknown},
		"responses":             {"responses", `{"input_tokens":12000,"output_tokens":2,"total_tokens":12002,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000}}`, 12000, 4000, 7000},
		"responses, not said":   {"responses", `{"input_tokens":12000,"output_tokens":2,"total_tokens":12002}`, 12000, unknown, unknown},
		"claude":                {"anthropic", `{"input_tokens":5,"output_tokens":2,"cache_read_input_tokens":1800,"cache_creation_input_tokens":200}`, 2005, 1800, 200},
		"claude, all of it":     {"anthropic", `{"input_tokens":0,"output_tokens":2,"cache_read_input_tokens":1800,"cache_creation_input_tokens":0}`, 1800, 1800, 0},
		"claude, null":          {"anthropic", `{"input_tokens":5,"output_tokens":2,"cache_read_input_tokens":null,"cache_creation_input_tokens":200}`, 205, unknown, 200},
		"claude, not said":      {"anthropic", `{"input_tokens":5,"output_tokens":2}`, 5, unknown, unknown},
		"claude, nonsense":      {"anthropic", `{"input_tokens":5,"output_tokens":2,"cache_read_input_tokens":-9,"cache_creation_input_tokens":9000000000000000000}`, 5, unknown, unknown},
		"gemini":                {"gemini", `{"promptTokenCount":3000,"cachedContentTokenCount":2048,"candidatesTokenCount":2,"totalTokenCount":3002}`, 3000, 2048, unknown},
		"gemini, not said":      {"gemini", `{"promptTokenCount":3000,"candidatesTokenCount":2,"totalTokenCount":3002}`, 3000, unknown, unknown},
	} {
		t.Run(name, func(t *testing.T) {
			f := formats[tc.format]
			field := `"usage":`
			if tc.format == "gemini" {
				field = `"usageMetadata":`
			}
			start, _, found := strings.Cut(f.ok, field)
			if !found {
				t.Fatal("no usage in the answer")
			}
			p, _ := connect(t, newFactory(), Spec{Provider: f.kind, Model: "m-1", BaseURL: gatewayURL}, answer{status: 200, body: start + field + tc.usage + "}"})
			res, err := p.Complete(t.Context(), question)
			if err != nil {
				t.Fatal(err)
			}
			if tc.input == unknown {
				if !res.UsageEstimated {
					t.Error("not estimated")
				}
			} else if res.PromptTokens != tc.input || res.CompletionTokens != 2 || res.TotalTokens != tc.input+2 {
				t.Errorf("input %d, answer %d, total %d; want input %d", res.PromptTokens, res.CompletionTokens, res.TotalTokens, tc.input)
			}
			if part(res.CacheRead) != tc.read || part(res.CacheWritten) != tc.written {
				t.Errorf("read %d, written %d; want %d, %d", part(res.CacheRead), part(res.CacheWritten), tc.read, tc.written)
			}
		})
	}
}

// Scenario 5.
func TestCachedTokens_SeveralCalls(t *testing.T) {
	n := func(v int) *int { return &v }
	r := &CompletionResponse{PromptTokens: 100, TotalTokens: 100, CacheRead: n(60), CacheWritten: n(0)}
	r.alsoPaid(&CompletionResponse{PromptTokens: 50, TotalTokens: 50, CacheRead: n(40)})
	if r.PromptTokens != 150 || part(r.CacheRead) != 100 || part(r.CacheWritten) != unknown {
		t.Errorf("input %d, read %d, written %d", r.PromptTokens, part(r.CacheRead), part(r.CacheWritten))
	}
	r.alsoPaid(nil)
	if part(r.CacheRead) != 100 {
		t.Error("no other call changed it")
	}
}
