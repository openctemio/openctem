package llm

import (
	"errors"
	"strings"
	"testing"
)

func geminiAt(base, model string) Spec {
	return Spec{Provider: ProviderGeminiCompatible, Model: model, BaseURL: base}
}

func TestGemini_PastedAddressGivesOneAddress(t *testing.T) {
	ok := answer{status: 200, body: formats["gemini"].ok}
	for base, want := range map[string]string{
		"https://gw.example.com":                                          "/v1beta/models/m:generateContent",
		"https://gw.example.com/v1beta":                                   "/v1beta/models/m:generateContent",
		"https://gw.example.com/v1beta/":                                  "/v1beta/models/m:generateContent",
		"https://gw.example.com/v1beta/models":                            "/v1beta/models/m:generateContent",
		"https://gw.example.com/v1beta/models/old:generateContent":        "/v1beta/models/m:generateContent",
		"https://models":                                                  "/v1beta/models/m:generateContent",
		"https://gw.example.com/gemini":                                   "/gemini/v1beta/models/m:generateContent",
		"https://gw.example.com/gemini/v1":                                "/gemini/v1/models/m:generateContent",
		"https://gw.example.com/models-proxy/v1alpha/models/old:anything": "/models-proxy/v1alpha/models/m:generateContent",
	} {
		p, g := connect(t, newFactory(), geminiAt(base, "m"), ok)
		if _, err := p.Complete(t.Context(), question); err != nil {
			t.Fatal(err)
		}
		if got := g.got[0].URL; got.Path != want || got.RawQuery != "" {
			t.Errorf("%s: calls %s, want %s", base, got, want)
		}
	}
}

// The model is in the path here: it never reaches another route.
func TestGemini_ModelStaysInItsPlace(t *testing.T) {
	for model, want := range map[string]string{
		"vendor/fast":  "/v1/models/vendor%2Ffast:generateContent",
		"@vendor/fast": "/v1/models/@vendor%2Ffast:generateContent",
		"fast:latest":  "/v1/models/fast:latest:generateContent",
	} {
		p, g := connect(t, newFactory(), geminiAt(gatewayURL, model), answer{status: 200, body: formats["gemini"].ok})
		if _, err := p.Complete(t.Context(), question); err != nil {
			t.Fatal(err)
		}
		if got := g.got[0].URL; got.EscapedPath() != want || got.Host != "gw.example.com" {
			t.Errorf("%s: calls %s, want %s", model, got.EscapedPath(), want)
		}
	}
	for _, model := range []string{"..", "a/../../admin", "a/./b", "../v1/keys"} {
		for format, f := range formats {
			if _, err := newFactory().BuildPlatformProvider(Spec{Provider: f.kind, Model: model, BaseURL: gatewayURL}); err == nil {
				t.Errorf("%s: the model %q is taken", format, model)
			}
		}
	}
}

func TestGemini_OnlyAWholeAnswerCounts(t *testing.T) {
	const usage = `"usageMetadata":{"promptTokenCount":3,"totalTokenCount":7}`
	for reason, want := range map[string]error{
		"STOP": nil, "MAX_TOKENS": nil, // Cut says so
		"SAFETY": ErrRefused, "RECITATION": ErrRefused, "BLOCKLIST": ErrRefused, "PROHIBITED_CONTENT": ErrRefused, "SPII": ErrRefused, "ESCALATION": ErrRefused,
		"FINISH_REASON_UNSPECIFIED": ErrInvalidResponse, "OTHER": ErrInvalidResponse, "LANGUAGE": ErrInvalidResponse,
		"MALFORMED_RESPONSE": ErrInvalidResponse, "CONTINUATION": ErrInvalidResponse, "UNEXPECTED_TOOL_CALL": ErrInvalidResponse, "BRAND_NEW": ErrInvalidResponse,
	} {
		for _, s := range []Spec{geminiAt(gatewayURL, "m"), {Provider: "gemini", Model: "m", APIKey: "k"}} {
			p, _ := connect(t, newFactory(), s, answer{status: 200,
				body: `{"candidates":[{"content":{"parts":[{"text":"half"}]},"finishReason":"` + reason + `"}],` + usage + `}`})
			res, err := p.Complete(t.Context(), question)
			if !errors.Is(err, want) || (want == nil && err != nil) {
				t.Errorf("%s %s: %v, want %v", s.Provider, reason, err, want)
			}
			if res == nil || res.TotalTokens != 7 || res.Cut() != (reason == "MAX_TOKENS") {
				t.Errorf("%s %s: %+v", s.Provider, reason, res)
			}
		}
	}
	// A question that was blocked is paid for, and the reason is the server's text.
	p, _ := connect(t, newFactory(), geminiAt(gatewayURL, "m"), answer{status: 200, body: `{"promptFeedback":{"blockReason":"` + secretText + `"}}`})
	res, err := p.Complete(t.Context(), question)
	if !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "corp.example") || res == nil || !res.UsageEstimated {
		t.Errorf("%+v %v", res, err)
	}
	// Thoughts are not the answer.
	p, _ = connect(t, newFactory(), geminiAt(gatewayURL, "m"), answer{status: 200,
		body: `{"candidates":[{"content":{"parts":[{"thought":true,"text":"hm"},{"text":"yes"}]},"finishReason":"STOP"}]}`})
	if res, err := p.Complete(t.Context(), question); err != nil || res.Content != "yes" {
		t.Errorf("%+v %v", res, err)
	}
}

func TestGemini_WhatIsLeftOutAndWhatNever(t *testing.T) {
	f := newFactory()
	ok := answer{status: 200, body: formats["gemini"].ok}
	refuse := func(message string) answer {
		return answer{status: 400, body: `{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"` + message + `"}}`}
	}
	p, g := connect(t, f, geminiAt(gatewayURL, "m"), refuse(`Unknown name \"responseMimeType\" at 'generation_config': Cannot find field.`), ok)
	res, err := p.Complete(t.Context(), question)
	if err != nil || !res.FormatRefused || len(g.got) != 2 {
		t.Fatalf("%+v %v after %d", res, err, len(g.got))
	}
	if c := g.body[1]["generationConfig"].(map[string]any); c["responseMimeType"] != nil || g.body[1]["systemInstruction"] == nil {
		t.Errorf("sent at last: %v", g.body[1])
	}
	next, g2 := connect(t, f, geminiAt(gatewayURL, "m"), ok)
	if _, err := next.Complete(t.Context(), question); err != nil || len(g2.got) != 1 {
		t.Errorf("learned nothing: %v after %d", err, len(g2.got))
	}
	for message, want := range map[string]error{
		`Unknown name \"systemInstruction\": Cannot find field.`: ErrNotSupported,
		"Developer instruction is not enabled for this model":    ErrNotSupported,
		"API key not valid. Please pass a valid API key.":        ErrAuthFailed,
	} {
		p, g := connect(t, newFactory(), geminiAt(gatewayURL, "m"), refuse(message))
		if _, err := p.Complete(t.Context(), question); !errors.Is(err, want) || len(g.got) != 1 {
			t.Errorf("%s: %v after %d, want %v", message, err, len(g.got), want)
		}
	}
}

// Google's own address stays the one it was.
func TestGemini_OwnAddressOfGoogle(t *testing.T) {
	p, g := connect(t, newFactory(), Spec{Provider: "gemini", Model: "gemini-x", APIKey: "k"}, answer{status: 200, body: formats["gemini"].ok})
	if _, err := p.Complete(t.Context(), question); err != nil {
		t.Fatal(err)
	}
	if got := g.got[0].URL.String(); got != "https://generativelanguage.googleapis.com/v1beta/models/gemini-x:generateContent" {
		t.Errorf("calls %s", got)
	}
	if g.got[0].Header.Get("X-Goog-Api-Key") != "k" {
		t.Error("the key is not in its header")
	}
}

// Google's cloud has the version in the middle of the address, and wants to be told
// whose text it reads.
func TestGeminiCompatible_VersionInsideTheAddress(t *testing.T) {
	for base, want := range map[string]string{
		"https://gw.example.com/v1/publishers/google":                                "/v1/publishers/google/models/m-1:generateContent",
		"https://gw.example.com/v1/projects/p/locations/global/publishers/google":    "/v1/projects/p/locations/global/publishers/google/models/m-1:generateContent",
		"https://gw.example.com/v1/publishers/google/models/other-1:generateContent": "/v1/publishers/google/models/m-1:generateContent",
		"https://gw.example.com/vendor":                                              "/vendor/v1beta/models/m-1:generateContent",
	} {
		p, g := connect(t, newFactory(), Spec{Provider: ProviderGeminiCompatible, Model: "m-1", BaseURL: base}, answer{status: 200, body: formats["gemini"].ok})
		if _, err := p.Complete(t.Context(), question); err != nil || g.got[0].URL.Path != want {
			t.Fatalf("%s: %s %v", base, g.got[0].URL.Path, err)
		}
		if c := g.body[0]["contents"].([]any)[0].(map[string]any); c["role"] != "user" {
			t.Errorf("%s: %v", base, c)
		}
	}
}
