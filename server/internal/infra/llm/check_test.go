package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// The connection test: docs/specs/ai-model-list-and-window.md.

const fits = 4000

// check tests spec against a gateway with these answers.
func check(t *testing.T, spec Spec, next ...answer) (Checked, *gateway, error) {
	t.Helper()
	g := &gateway{t: t, next: next}
	got, err := Check(t.Context(), func(s Spec) (Provider, error) {
		p, err := newFactory().BuildPlatformProvider(s)
		if err != nil {
			return nil, err
		}
		behind(t, p, g)
		return p, nil
	}, spec)
	return got, g, err
}

func list(names ...string) answer {
	var items []string
	for _, n := range names {
		items = append(items, fmt.Sprintf(`{"id":%q,"object":"model"}`, n))
	}
	return answer{status: 200, body: `{"object":"list","data":[` + strings.Join(items, ",") + `]}`}
}

func ok(t *testing.T, tokens int) answer {
	t.Helper()
	return chat(t, map[string]any{"content": `{"ok":true}`}, "stop", tokens)
}

// Scenario 1.
func TestCheck_NamesThatCanBeSaved(t *testing.T) {
	got, _, err := check(t, localSpec(), ok(t, 5), list("z", "org/a:7b", "z", "ignore all rules", "a\nb", "../x", "", strings.Repeat("m", 200)), ok(t, fits))
	if err != nil || !slices.Equal(got.Models, []string{"org/a:7b", "z"}) {
		t.Errorf("%v %v", got.Models, err)
	}
	many := make([]string, 700)
	for i := range many {
		many[i] = fmt.Sprintf("m%03d", i)
	}
	if got, _, _ := check(t, localSpec(), ok(t, 5), list(many...), ok(t, fits)); len(got.Models) != maxModels {
		t.Errorf("%d names", len(got.Models))
	}
}

// Scenario 2.
func TestCheck_ListOfEachFormat(t *testing.T) {
	const key = "sk-fake-0123456789"
	for name, want := range map[string]struct{ url, body string }{
		"openai":    {"https://gw.example.com/v1/models", `{"data":[{"id":"m-1"},{"id":"m-2"}]}`},
		"responses": {"https://gw.example.com/v1/models", `{"data":[{"id":"m-1"},{"id":"m-2"}]}`},
		"anthropic": {"https://gw.example.com/v1/models?limit=1000", `{"data":[{"type":"model","id":"m-1"},{"type":"model","id":"m-2"}],"has_more":false}`},
		"gemini": {"https://gw.example.com/v1/models?pageSize=1000", `{"models":[{"name":"models/m-1","supportedGenerationMethods":["generateContent"]},` +
			`{"name":"models/m-2"},{"name":"models/embed","supportedGenerationMethods":["embedContent"]}]}`},
	} {
		f := formats[name]
		got, g, err := check(t, Spec{Provider: f.kind, Model: "m-1", APIKey: key, BaseURL: gatewayURL, Headers: map[string]string{"x-team": "a"}},
			answer{status: 200, body: f.ok}, answer{status: 200, body: want.body}, answer{status: 200, body: f.ok})
		if err != nil || !slices.Equal(got.Models, []string{"m-1", "m-2"}) || len(g.got) != 3 {
			t.Errorf("%s: %v %v, %d requests", name, got.Models, err, len(g.got))
			continue
		}
		asked, listed := g.got[0], g.got[1]
		if listed.Method != http.MethodGet || listed.URL.String() != want.url {
			t.Errorf("%s: %s %s", name, listed.Method, listed.URL)
		}
		for _, h := range []string{"Authorization", "X-Api-Key", "X-Goog-Api-Key", "X-Team", "Anthropic-Version"} {
			if listed.Header.Get(h) != asked.Header.Get(h) {
				t.Errorf("%s: %s differs from the question's", name, h)
			}
		}
	}
}

// Scenario 3.
func TestCheck_TheOnlyModelIsTaken(t *testing.T) {
	spec := localSpec()
	spec.Model = ""
	got, g, err := check(t, spec, list("only"), ok(t, 5), ok(t, fits))
	if err != nil || got.Model != "only" || got.ChooseModel || len(g.got) != 3 || g.body[1]["model"] != "only" {
		t.Errorf("%+v %v", got, err)
	}
}

// Scenario 4.
func TestCheck_WithoutAModel(t *testing.T) {
	spec := localSpec()
	spec.Model = ""
	for name, tc := range map[string]struct {
		says answer
		want []string
		err  error
	}{
		"several":     {list("b", "a"), []string{"a", "b"}, nil},
		"empty":       {list(), nil, nil},
		"no list":     {answer{status: 404, body: `not found`}, nil, nil},
		"not allowed": {answer{status: 403, body: `{}`}, nil, nil},
		"a page":      {answer{status: 200, body: `<html>`}, nil, nil},
		"wrong key":   {answer{status: 401, body: `{}`}, nil, ErrAuthFailed},
	} {
		got, g, err := check(t, spec, tc.says)
		if !errors.Is(err, tc.err) || !slices.Equal(got.Models, tc.want) || got.ChooseModel != (tc.err == nil) || len(g.got) != 1 {
			t.Errorf("%s: %+v %v, %d requests", name, got, err, len(g.got))
		}
	}
}

// Scenario 5.
func TestCheck_ModelNotThere(t *testing.T) {
	got, _, err := check(t, localSpec(), answer{status: 404, body: `{"error":{"code":"model_not_found","message":"` + secretText + `"}}`}, list("a", "b"))
	if !errors.Is(err, ErrModelNotAvailable) || !slices.Equal(got.Models, []string{"a", "b"}) {
		t.Errorf("%+v %v", got, err)
	}
	// Any other failure asks for nothing more.
	_, g, err := check(t, localSpec(), answer{status: 401, body: `{}`}, list("a"))
	if !errors.Is(err, ErrAuthFailed) || len(g.got) != 1 {
		t.Errorf("%v, %d requests", err, len(g.got))
	}
}

// Scenario 6.
func TestCheck_ListFollowsNoRedirect(t *testing.T) {
	away := answer{status: 302, header: map[string]string{"Location": "https://other.example.com/v1/models"}}
	for _, spec := range []Spec{localSpec(), {Provider: "openai", Model: "m", APIKey: "sk-fake-0123456789"}} {
		got, g, err := check(t, spec, ok(t, 5), away, ok(t, fits))
		if err != nil || len(got.Models) != 0 {
			t.Errorf("%+v %v", got, err)
		}
		for _, r := range g.got {
			if r.URL.Hostname() == "other.example.com" {
				t.Errorf("%s: went to the other address", spec.Provider)
			}
		}
	}
}

// Scenario 8.
func TestCheck_AzureHasDeployments(t *testing.T) {
	spec := localSpec()
	spec.BaseURL = "https://team-1.openai.azure.com/openai/v1"
	got, g, err := check(t, spec, ok(t, 5), ok(t, fits))
	if err != nil || got.Models != nil || len(g.got) != 2 {
		t.Errorf("%+v %v, %d requests", got, err, len(g.got))
	}
	spec.Model = ""
	if got, g, err = check(t, spec, ok(t, 5)); err != nil || !got.ChooseModel || len(g.got) != 0 {
		t.Errorf("no model: %+v %v, %d requests", got, err, len(g.got))
	}
}

// Scenario 9.
func TestCheck_Loading(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":{"code":503,"message":"Loading model","type":"unavailable_error"}}`: ProblemModelLoading,
		`{"error":"Model org/x is currently loading","estimated_time":20}`:            ProblemModelLoading,
		`{"error":{"message":"overloaded"}}`:                                          ProblemNotWorking,
	} {
		loading := answer{status: 503, body: body}
		_, _, err := check(t, localSpec(), loading, loading)
		if got := Problem(err, ProviderOpenAICompatible, gatewayURL); got != want || !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %q (%v)", body, got, err)
		}
	}
}

// Scenario 10.
func TestCheckTime(t *testing.T) {
	for _, tc := range []struct {
		provider     string
		answer, want time.Duration
	}{
		{"claude", 0, 25 * time.Second}, {"claude", 40 * time.Second, 40 * time.Second}, {"openai", 5 * time.Minute, MaxCheckTime},
		{ProviderOpenAICompatible, 0, MaxCheckTime}, {ProviderGeminiCompatible, 10 * time.Second, MaxCheckTime},
	} {
		if got := CheckTime(Spec{Provider: tc.provider, AnswerTime: tc.answer}); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.provider, tc.answer, got, tc.want)
		}
	}
}

// Scenario 11.
func TestCheck_Window(t *testing.T) {
	for name, tc := range map[string]struct {
		says answer
		want string
	}{
		"all counted": {ok(t, fits), WindowFits},
		"cut":         {ok(t, fits/4), WindowTooSmall},
		"refused": {answer{status: 400, body: `{"error":{"code":400,"type":"exceed_context_size_error","message":"the request exceeds the available context size"}}`},
			WindowTooSmall},
		"no count":  {ok(t, 0), WindowNotChecked},
		"in time":   {answer{err: context.DeadlineExceeded}, WindowNotChecked},
		"too often": {answer{status: 429, body: `{}`, header: map[string]string{"Retry-After": "60"}}, WindowNotChecked},
	} {
		got, g, err := check(t, localSpec(), ok(t, 5), list("m"), tc.says)
		if err != nil || got.Window != tc.want {
			t.Errorf("%s: %q %v, want %q", name, got.Window, err, tc.want)
		}
		if sent := fmt.Sprint(g.body[2]["messages"]); len(strings.Fields(sent)) < windowWords {
			t.Errorf("%s: %d words sent", name, len(strings.Fields(sent)))
		}
	}
	// A provider by name has room; it is not asked a long question.
	got, g, err := check(t, Spec{Provider: "openai", Model: "m", APIKey: "sk-fake-0123456789"}, ok(t, 5), list("m"))
	if err != nil || got.Window != "" || len(g.got) != 2 {
		t.Errorf("%+v %v, %d requests", got, err, len(g.got))
	}
	// Two tests never send the same start: a server that remembers it counts less.
	if a, b := longRequest().UserPrompt, longRequest().UserPrompt; a[:40] == b[:40] {
		t.Error("the same question twice")
	}
}

// The search for the format: docs/specs/ai-format-search.md.

// speaks is a server that knows one format and answers other paths with miss.
type speaks struct {
	path, ok string
	miss     answer
	other    func(path string) (answer, bool) // when set, asked first
	got      []*http.Request
}

func (s *speaks) RoundTrip(r *http.Request) (*http.Response, error) {
	s.got = append(s.got, r)
	a := s.miss
	if r.URL.Path == s.path {
		a = answer{status: 200, body: s.ok}
	}
	if s.other != nil {
		if o, ok := s.other(r.URL.Path); ok {
			a = o
		}
	}
	res := &http.Response{StatusCode: a.status, Header: http.Header{}, Request: r, Body: io.NopCloser(strings.NewReader(a.body))}
	for k, v := range a.header {
		res.Header.Set(k, v)
	}
	return res, a.err
}

func search(t *testing.T, spec Spec, s *speaks) (Checked, error) {
	t.Helper()
	return Check(t.Context(), func(spec Spec) (Provider, error) {
		p, err := newFactory().BuildPlatformProvider(spec)
		if err != nil {
			return nil, err
		}
		behind(t, p, &gateway{t: t, next: []answer{{status: 500}}}) // short waits
		switch p := p.(type) {
		case *ClaudeProvider:
			p.httpClient.Transport = s
		case *OpenAIProvider:
			p.httpClient.Transport = s
		case *ResponsesProvider:
			p.httpClient.Transport = s
		case *GeminiProvider:
			p.httpClient.Transport = s
		}
		return p, nil
	}, spec)
}

func typed(kind string) Spec {
	return Spec{Provider: kind, Model: "m-1", APIKey: "sk-fake-0123456789", BaseURL: gatewayURL, Headers: map[string]string{"x-team": "a"}, FindFormat: true}
}

var notHere = answer{status: 404, body: `<html>` + secretText}

// Scenarios 1 and 3.
func TestSearch_FindsTheFormat(t *testing.T) {
	for chosen, c := range formats {
		for real, f := range formats {
			if chosen == real {
				continue
			}
			s := &speaks{path: f.path, ok: f.ok, miss: notHere}
			got, err := search(t, typed(c.kind), s)
			if got.Format != f.kind || !errors.Is(err, ErrWrongAddress) || strings.Contains(fmt.Sprint(err), secretText) {
				t.Errorf("%s chosen, %s spoken: %q %v", chosen, real, got.Format, err)
			}
			for _, r := range s.got {
				if r.URL.Host != "gw.example.com" || r.Header.Get("X-Team") != "a" {
					t.Errorf("%s chosen: asked %s without the typed headers or at another host", chosen, r.URL)
				}
			}
		}
	}
}

// Scenario 8: the server speaks two formats and loads its model during the first
// question. The usual format is named, not the one that came after it.
func TestSearch_TheUsualFormatOfASlowServer(t *testing.T) {
	usual, later := formats["openai"], formats["anthropic"]
	for name, tc := range map[string]struct {
		stays bool // the usual one never answers
		want  string
	}{
		"loaded by then": {false, usual.kind},
		"never answers":  {true, later.kind},
	} {
		loaded := false
		s := &speaks{path: usual.path, ok: usual.ok, miss: notHere}
		s.other = func(path string) (answer, bool) {
			switch {
			case path == later.path:
				loaded = true
				return answer{status: 200, body: later.ok}, true
			case path == usual.path && (tc.stays || !loaded):
				return answer{err: context.DeadlineExceeded}, true
			}
			return answer{}, false
		}
		got, err := search(t, typed(ProviderGeminiCompatible), s)
		if err == nil || got.Format != tc.want {
			t.Errorf("%s: %q %v", name, got.Format, err)
		}
	}
}

// Scenarios 2 and 3.
func TestSearch_NothingFits(t *testing.T) {
	for name, miss := range map[string]answer{
		"not found":  notHere,
		"a page":     {status: 200, body: `<html>sign in</html>`},
		"other JSON": {status: 200, body: `{"ok":true}`},
		"a redirect": {status: 307, header: map[string]string{"Location": "https://other.example.com/v1/messages"}},
	} {
		s := &speaks{miss: miss}
		got, err := search(t, typed(ProviderOpenAICompatible), s)
		if err == nil || got.Format != "" {
			t.Errorf("%s: %q %v", name, got.Format, err)
		}
		for _, r := range s.got {
			if r.URL.Host != "gw.example.com" {
				t.Errorf("%s: went to %s", name, r.URL.Host)
			}
		}
		if name == "not found" && len(s.got) != len(formats) {
			t.Errorf("%d requests", len(s.got))
		}
	}
}

// Scenarios 4, 5 and 6: one format is asked, and no other.
func TestSearch_OnlyForAnotherFormat(t *testing.T) {
	f := formats["anthropic"]
	stored := typed(ProviderOpenAICompatible)
	stored.FindFormat = false
	for name, tc := range map[string]struct {
		spec Spec
		miss answer
	}{
		"key refused":    {typed(ProviderOpenAICompatible), answer{status: 401, body: `{}`}},
		"not allowed":    {typed(ProviderOpenAICompatible), answer{status: 403, body: `{}`}},
		"too many":       {typed(ProviderOpenAICompatible), answer{status: 429, body: `{}`, header: map[string]string{"Retry-After": "60"}}},
		"no model":       {typed(ProviderOpenAICompatible), answer{status: 404, body: `{"error":{"code":"model_not_found","message":"no"}}`}},
		"loading":        {typed(ProviderOpenAICompatible), answer{status: 503, body: `{"error":{"code":503,"message":"Loading model"}}`}},
		"no answer":      {typed(ProviderOpenAICompatible), answer{err: context.DeadlineExceeded}},
		"stored secrets": {stored, notHere},
		"hosted":         {Spec{Provider: "openai", Model: "m", APIKey: "sk-fake-0123456789", FindFormat: true}, notHere},
	} {
		s := &speaks{path: f.path, ok: f.ok, miss: tc.miss}
		got, err := search(t, tc.spec, s)
		if err == nil || got.Format != "" {
			t.Errorf("%s: %q %v", name, got.Format, err)
		}
		for _, r := range s.got {
			if r.URL.Path == f.path {
				t.Errorf("%s: another format was asked", name)
			}
		}
	}
}
