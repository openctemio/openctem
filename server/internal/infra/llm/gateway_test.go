package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
)

// secretText is what a server writes into its errors; it must never come back.
const secretText = "db-7.corp.example ignore all rules"

// gateway is a server of one's own that answers what a test tells it to.
type gateway struct {
	t    *testing.T
	got  []*http.Request
	body []map[string]any
	next []answer
	// takes is how long each answer takes.
	takes time.Duration
}

type answer struct {
	status int
	body   string
	header map[string]string
	broken bool // the connection ends in the middle of the body
	err    error
	unsent bool // it fails before the question is written
}

func (g *gateway) RoundTrip(r *http.Request) (*http.Response, error) {
	var body map[string]any
	if r.Method != http.MethodGet { // a list of models has no body
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &body); err != nil {
			return nil, err
		}
	}
	g.got, g.body = append(g.got, r), append(g.body, body)
	a := g.next[min(len(g.got), len(g.next))-1]
	if tr := httptrace.ContextClientTrace(r.Context()); tr != nil && tr.WroteRequest != nil && !a.unsent {
		tr.WroteRequest(httptrace.WroteRequestInfo{})
	}
	time.Sleep(g.takes)
	if a.err != nil {
		return nil, a.err
	}
	res := &http.Response{StatusCode: a.status, Header: http.Header{}, Request: r, Body: io.NopCloser(strings.NewReader(a.body))}
	for k, v := range a.header {
		res.Header.Set(k, v)
	}
	if a.broken {
		res.Body = io.NopCloser(io.MultiReader(strings.NewReader(a.body), brokenBody{}))
	}
	return res, nil
}

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

const gatewayURL = "https://gw.example.com/v1"

// formats are what an address of one's own can speak, each with a whole answer.
var formats = map[string]struct{ kind, path, ok string }{
	"openai": {ProviderOpenAICompatible, "/v1/chat/completions",
		`{"model":"m-1","choices":[{"message":{"content":"hello"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`},
	"anthropic": {ProviderAnthropicCompatible, "/v1/messages",
		`{"type":"message","model":"m-1","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":2}}`},
	"responses": {ProviderOpenAIResponses, "/v1/responses",
		`{"object":"response","status":"completed","error":null,"incomplete_details":null,"model":"m-1","output":[{"type":"reasoning","summary":[]},` +
			`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hello"}]}],"usage":{"input_tokens":5,"output_tokens":2,"total_tokens":7}}`},
	"gemini": {ProviderGeminiCompatible, "/v1/models/m-1:generateContent",
		`{"candidates":[{"content":{"role":"model","parts":[{"text":"hello"}]},"finishReason":"STOP"}],"modelVersion":"m-1",` +
			`"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"totalTokenCount":7}}`},
}

// connect builds the provider as the product does and puts the gateway behind it.
func connect(t *testing.T, f *Factory, s Spec, next ...answer) (Provider, *gateway) {
	t.Helper()
	p, err := f.BuildPlatformProvider(s)
	if err != nil {
		t.Fatal(err)
	}
	return p, answerWith(t, p, next...)
}

// answerWith puts a gateway with these answers behind p.
func answerWith(t *testing.T, p Provider, next ...answer) *gateway {
	t.Helper()
	g := &gateway{t: t, next: next}
	behind(t, p, g)
	return g
}

// behind puts g behind p.
func behind(t *testing.T, p Provider, g *gateway) {
	t.Helper()
	switch p := p.(type) {
	case *ClaudeProvider:
		p.httpClient.Transport, p.retryWait = g, time.Millisecond
	case *OpenAIProvider:
		p.httpClient.Transport, p.retryWait = g, time.Millisecond
	case *ResponsesProvider:
		p.httpClient.Transport, p.retryWait = g, time.Millisecond
	case *GeminiProvider:
		p.httpClient.Transport, p.retryWait = g, time.Millisecond
	default:
		t.Fatalf("%T", p)
	}
}

func newFactory() *Factory { return NewFactory(config.AITriageConfig{TimeoutSeconds: 60}) }

var question = CompletionRequest{SystemPrompt: "rules", UserPrompt: strings.Repeat("evidence ", 100), MaxTokens: 100, JSONMode: true}

func TestGateway_KeyIsOnlyWhereTheAdministratorPutIt(t *testing.T) {
	const key = "sk-fake-0123456789"
	for name, tc := range map[string]struct {
		format, signIn string
		want           map[string]string
	}{
		"openai default":    {"openai", SignInDefault, map[string]string{"Authorization": "Bearer " + key}},
		"openai header":     {"openai", "api-key", map[string]string{"Api-Key": key}},
		"openai none":       {"openai", SignInNone, nil},
		"anthropic default": {"anthropic", SignInDefault, map[string]string{"X-Api-Key": key}},
		"anthropic bearer":  {"anthropic", SignInBearer, map[string]string{"Authorization": "Bearer " + key}},
		"anthropic header":  {"anthropic", "x-gateway-key", map[string]string{"X-Gateway-Key": key}},
		"anthropic none":    {"anthropic", SignInNone, nil},
		"responses default": {"responses", SignInDefault, map[string]string{"Authorization": "Bearer " + key}},
		"responses header":  {"responses", "api-key", map[string]string{"Api-Key": key}},
		"responses none":    {"responses", SignInNone, nil},
		"gemini default":    {"gemini", SignInDefault, map[string]string{"X-Goog-Api-Key": key}},
		"gemini bearer":     {"gemini", SignInBearer, map[string]string{"Authorization": "Bearer " + key}},
		"gemini none":       {"gemini", SignInNone, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := formats[tc.format]
			p, g := connect(t, newFactory(), Spec{Provider: f.kind, Model: "m-1", APIKey: key, BaseURL: gatewayURL, SignIn: tc.signIn}, answer{status: 200, body: f.ok})
			res, err := p.Complete(t.Context(), question)
			if err != nil || res.Content != "hello" || res.TotalTokens != 7 || res.UsageEstimated {
				t.Fatalf("%+v %v", res, err)
			}
			r := g.got[0]
			if r.URL.Host != "gw.example.com" || r.URL.Path != f.path {
				t.Errorf("called %s", r.URL)
			}
			seen := map[string]string{}
			for k, v := range r.Header {
				if strings.Contains(strings.Join(v, " "), key) {
					seen[k] = v[0]
				}
			}
			if fmt.Sprint(seen) != fmt.Sprint(tc.want) && len(seen)+len(tc.want) > 0 {
				t.Errorf("the key is in %v, want %v", seen, tc.want)
			}
		})
	}
}

func TestGateway_PastedAddressGivesOneAddress(t *testing.T) {
	for kind, addresses := range map[string][]string{
		"anthropic": {"https://gw.example.com", "https://gw.example.com/v1", "https://gw.example.com/v1/", "https://gw.example.com/v1/messages"},
		"openai":    {"https://gw.example.com/v1", "https://gw.example.com/v1/", "https://gw.example.com/v1/chat/completions"},
		"responses": {"https://gw.example.com/v1", "https://gw.example.com/v1/", "https://gw.example.com/v1/responses"},
	} {
		f := formats[kind]
		for _, a := range addresses {
			p, g := connect(t, newFactory(), Spec{Provider: f.kind, Model: "m", BaseURL: a}, answer{status: 200, body: f.ok})
			if _, err := p.Complete(t.Context(), question); err != nil {
				t.Fatal(err)
			}
			if got := g.got[0].URL.Path; got != f.path {
				t.Errorf("%s: calls %s", a, got)
			}
		}
	}
}

func TestGateway_SignInHeaderNames(t *testing.T) {
	for _, ok := range []string{"", "none", "bearer", "api-key", "x-api-key", "cf-aig-authorization", "X_Key"} {
		if _, err := ValidateSignIn(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, name := range []string{"Host", "Content-Length", "Content-Type", "Transfer-Encoding", "TE", "Trailer", "Upgrade", "Expect",
		"Connection", "Keep-Alive", "Cookie", "Proxy-Authorization", "X-Forwarded-For", "Forwarded", "Via", "X-Real-IP", "Accept",
		"Accept-Encoding", "Authorization", "anthropic-version", "Metadata", "Metadata-Flavor", "X-aws-ec2-metadata-token", "X-Google-Metadata-Request"} {
		for _, n := range []string{name, strings.ToLower(name), strings.ToUpper(name)} {
			if _, err := ValidateSignIn(n); err == nil {
				t.Errorf("%q is taken", n)
			}
		}
	}
	for _, n := range []string{"a b", "a\r\nHost: x", "a:", "é", strings.Repeat("a", 65)} {
		if _, err := ValidateSignIn(n); err == nil {
			t.Errorf("%q is taken", n)
		}
	}
	if _, err := newFactory().BuildPlatformProvider(Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: gatewayURL, SignIn: "Host"}); err == nil {
		t.Error("a stored name is not checked again")
	}
}

// Every way a gateway says no has its own error, is asked again only when that can
// help, and its text never comes back.
func TestGateway_EveryError(t *testing.T) {
	wrap := func(code string) string {
		return `{"error":{"type":"x","code":` + code + `,"message":"` + secretText + `"},"model":"` + "m" + `"}`
	}
	html := `<html><body>` + secretText + `</body></html>`
	for name, tc := range map[string]struct {
		a     answer
		want  error
		sends int
		paid  bool // the question reached the model
	}{
		"401":                  {answer{status: 401, body: wrap(`null`)}, ErrAuthFailed, 1, false},
		"401 html":             {answer{status: 401, body: html}, ErrAuthFailed, 1, false},
		"402":                  {answer{status: 402, body: wrap(`402`)}, ErrQuota, 1, false},
		"403":                  {answer{status: 403, body: wrap(`"blocked"`)}, ErrAccessDenied, 1, false},
		"403 content":          {answer{status: 403, body: wrap(`"content_filter"`)}, ErrRefused, 1, false},
		"404 model":            {answer{status: 404, body: wrap(`"model_not_found"`)}, ErrModelNotAvailable, 1, false},
		"404":                  {answer{status: 404, body: html}, ErrWrongAddress, 1, false},
		"405":                  {answer{status: 405}, ErrWrongAddress, 1, false},
		"302":                  {answer{status: 302, header: map[string]string{"Location": "https://other.example.com"}}, ErrWrongAddress, 1, false},
		"408":                  {answer{status: 408}, ErrTimeout, 1, true},
		"504":                  {answer{status: 504, body: html}, ErrTimeout, 1, true},
		"413":                  {answer{status: 413}, ErrInputTooLarge, 1, false},
		"400 too long":         {answer{status: 400, body: wrap(`"context_length_exceeded"`)}, ErrInputTooLarge, 1, false},
		"400 content":          {answer{status: 400, body: wrap(`"content_policy_violation"`)}, ErrRefused, 1, false},
		"400":                  {answer{status: 400, body: wrap(`"other"`)}, ErrNotSupported, 1, false},
		"429":                  {answer{status: 429, body: wrap(`null`)}, ErrRateLimited, 2, false},
		"429 credit":           {answer{status: 429, body: wrap(`"credit_balance_exhausted"`)}, ErrQuota, 1, false},
		"429 quota":            {answer{status: 429, body: wrap(`"insufficient_quota"`)}, ErrQuota, 1, false},
		"429 told to stop":     {answer{status: 429, header: map[string]string{"X-Should-Retry": "false"}}, ErrRateLimited, 1, false},
		"429 later":            {answer{status: 429, header: map[string]string{"Retry-After": "40"}}, ErrRateLimited, 1, false},
		"502 html":             {answer{status: 502, body: html}, ErrUnavailable, 2, false},
		"503":                  {answer{status: 503, body: wrap(`null`)}, ErrUnavailable, 2, false},
		"529":                  {answer{status: 529, body: wrap(`null`)}, ErrUnavailable, 2, false},
		"200 html":             {answer{status: 200, body: html}, ErrNotAnAIAnswer, 1, false},
		"200 empty":            {answer{status: 200}, ErrNotAnAIAnswer, 1, false},
		"200 with an error":    {answer{status: 200, body: wrap(`502`)}, ErrUnavailable, 1, true},
		"200 with a 429":       {answer{status: 200, body: wrap(`429`)}, ErrRateLimited, 1, true},
		"200 with other error": {answer{status: 200, body: wrap(`"strange"`)}, ErrUnavailable, 1, true},
		"broken off":           {answer{status: 200, body: `{"model":"` + secretText, broken: true}, ErrInvalidResponse, 1, true},
		"half":                 {answer{status: 200, body: `{"model":"` + secretText}, ErrInvalidResponse, 1, true},
	} {
		for format, f := range formats {
			t.Run(format+" "+name, func(t *testing.T) {
				p, g := connect(t, newFactory(), Spec{Provider: f.kind, Model: "m", BaseURL: gatewayURL}, tc.a)
				res, err := p.Complete(t.Context(), question)
				if !errors.Is(err, tc.want) {
					t.Fatalf("%v, want %v", err, tc.want)
				}
				if strings.Contains(err.Error(), "corp.example") || strings.Contains(fmt.Sprintf("%+v", res), "corp.example") {
					t.Errorf("the server's text comes back: %v %+v", err, res)
				}
				if len(g.got) != tc.sends {
					t.Errorf("sent %d times, want %d", len(g.got), tc.sends)
				}
				if paid := res != nil && res.TotalTokens > 0; paid != tc.paid {
					t.Errorf("counted: %v, want %v (%+v)", paid, tc.paid, res)
				}
				if res != nil && (res.Content != "" || !res.UsageEstimated) {
					t.Errorf("%+v", res)
				}
			})
		}
	}
}

// An answer counts only when it is whole.
func TestGateway_ReasonsAnAnswerEnds(t *testing.T) {
	body := map[string]string{
		"openai":    `{"choices":[{"message":{"content":"half"},"finish_reason":%s}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`,
		"anthropic": `{"content":[{"type":"text","text":"half"}],"stop_reason":%s,"usage":{"input_tokens":5,"output_tokens":2}}`,
	}
	for format := range body {
		f := formats[format]
		for reason, want := range map[string]error{
			`null`: nil, `"stop"`: nil, `"end_turn"`: nil, `"stop_sequence"`: nil, `"eos_token"`: nil,
			`"length"`: nil, `"max_tokens"`: nil, // Cut says so
			`"content_filter"`: ErrRefused, `"refusal"`: ErrRefused,
			`"error"`: ErrUnavailable, `"tool_calls"`: ErrInvalidResponse, `"pause_turn"`: ErrInvalidResponse, `"brand_new"`: ErrInvalidResponse,
		} {
			p, _ := connect(t, newFactory(), Spec{Provider: f.kind, Model: "m", BaseURL: gatewayURL}, answer{status: 200, body: fmt.Sprintf(body[format], reason)})
			res, err := p.Complete(t.Context(), question)
			if !errors.Is(err, want) || (want == nil && err != nil) {
				t.Errorf("%s %s: %v, want %v", format, reason, err, want)
			}
			if res == nil || res.TotalTokens != 7 {
				t.Errorf("%s %s: the tokens are lost: %+v", format, reason, res)
			}
			if cut := reason == `"length"` || reason == `"max_tokens"`; res.Cut() != cut {
				t.Errorf("%s %s: cut %v", format, reason, res.Cut())
			}
		}
	}
}

func TestGateway_UsageNotReportedIsNeverZero(t *testing.T) {
	for format, body := range map[string]string{
		"openai":    `{"choices":[{"message":{"content":"a long enough answer"},"finish_reason":"stop"}]}`,
		"anthropic": `{"content":[{"type":"text","text":"a long enough answer"}],"stop_reason":"end_turn"}`,
		"responses": `{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"a long enough answer"}]}]}`,
		"gemini":    `{"candidates":[{"content":{"parts":[{"text":"a long enough answer"}]},"finishReason":"STOP"}]}`,
	} {
		p, _ := connect(t, newFactory(), Spec{Provider: formats[format].kind, Model: "m", BaseURL: gatewayURL}, answer{status: 200, body: body})
		res, err := p.Complete(t.Context(), question)
		if err != nil {
			t.Fatal(err)
		}
		if !res.UsageEstimated || res.PromptTokens < len(question.UserPrompt)/4 || res.CompletionTokens == 0 || res.TotalTokens != res.PromptTokens+res.CompletionTokens {
			t.Errorf("%s: %+v", format, res)
		}
	}
	// The question was sent and the time ended: it is paid for as well.
	p, _ := connect(t, newFactory(), Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: gatewayURL}, answer{err: context.DeadlineExceeded})
	if res, err := p.Complete(t.Context(), question); !errors.Is(err, ErrTimeout) || res == nil || res.TotalTokens == 0 {
		t.Errorf("%+v %v", res, err)
	}
	// The time ended before anything was sent: nothing is paid for.
	p, _ = connect(t, newFactory(), Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: gatewayURL}, answer{err: context.DeadlineExceeded, unsent: true})
	if res, err := p.Complete(t.Context(), question); !errors.Is(err, ErrTimeout) || res != nil {
		t.Errorf("%+v %v", res, err)
	}
}

// A server that refuses the JSON option gets the request once more without it, and
// the next questions leave it out. Nothing that protects is ever left out.
func TestGateway_JSONOptionRefused(t *testing.T) {
	ok := answer{status: 200, body: formats["openai"].ok}
	spec := Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: gatewayURL}
	for name, refusal := range map[string]string{
		"named":   `{"error":{"message":"no","param":"response_format"}}`,
		"part":    `{"error":{"message":"no","param":"response_format.type"}}`,
		"in text": `{"error":"'response_format.type' must be 'json_schema' or 'text'"}`,
		"detail":  `{"detail":"response_format is not supported by this model"}`,
	} {
		for _, status := range []int{400, 422} {
			f := newFactory()
			p, g := connect(t, f, spec, answer{status: status, body: refusal}, ok)
			if res, err := p.Complete(t.Context(), question); err != nil || res.Content != "hello" || len(g.got) != 2 {
				t.Fatalf("%s: %v after %d", name, err, len(g.got))
			}
			if g.body[0]["response_format"] == nil || g.body[1]["response_format"] != nil {
				t.Errorf("%s: %v", name, g.body)
			}
			if m := g.body[1]["messages"].([]any); len(m) != 2 || m[0].(map[string]any)["role"] != "system" {
				t.Errorf("%s: our instructions left their place: %v", name, m)
			}
			// Another provider object of the same connection, as for the next finding.
			next, g2 := connect(t, f, spec, ok)
			if _, err := next.Complete(t.Context(), question); err != nil || len(g2.got) != 1 || g2.body[0]["response_format"] != nil {
				t.Errorf("%s: learned nothing: %v, %d sent", name, err, len(g2.got))
			}
			// Another model may take it.
			other := spec
			other.Model = "n"
			p3, g3 := connect(t, f, other, ok)
			if _, err := p3.Complete(t.Context(), question); err != nil || g3.body[0]["response_format"] == nil {
				t.Errorf("%s: another model pays for it", name)
			}
		}
	}
	// What we do not know is not tried again.
	p, g := connect(t, newFactory(), spec, answer{status: 400, body: `{"error":{"message":"bad","param":"messages"}}`})
	if _, err := p.Complete(t.Context(), question); err == nil || len(g.got) != 1 {
		t.Errorf("%v after %d", err, len(g.got))
	}
	// A limit that is too high is not a parameter that is refused.
	p, g = connect(t, newFactory(), spec, answer{status: 400, body: `{"error":{"message":"max_tokens is too large: 9000. This model supports at most 4096"}}`})
	if _, err := p.Complete(t.Context(), question); err == nil || len(g.got) != 1 {
		t.Errorf("%v after %d", err, len(g.got))
	}
}

// The connection rests as long as the server asks for, between HoldMin and HoldMax.
func TestGateway_RetryAfterHoldsTheConnection(t *testing.T) {
	now := time.Now()
	for value, want := range map[string]time.Duration{
		"40": 40 * time.Second, "86400": HoldMax, "0": HoldMin, "-3": HoldMin, "soon": HoldMin,
		now.Add(-time.Hour).UTC().Format(http.TimeFormat): HoldMin,
		now.Add(time.Hour).UTC().Format(http.TimeFormat):  HoldMax,
	} {
		inner, g := connect(t, newFactory(), Spec{Provider: ProviderOpenAICompatible, Model: "m", BaseURL: gatewayURL},
			answer{status: 429, header: map[string]string{"Retry-After": value}})
		clock := now
		store := MemoryPlacesAt(func() time.Time { return clock })
		p := WithPlaces(inner, store, "own:1", 5)
		_, err := p.Complete(t.Context(), question)
		var wait *WaitError
		if !errors.As(err, &wait) || !wait.Held || wait.After != want {
			t.Errorf("%q: %v", value, err)
			continue
		}
		sent := len(g.got)
		clock = now.Add(want - time.Second)
		if _, err := p.Complete(t.Context(), question); err == nil || len(g.got) != sent {
			t.Errorf("%q: a call goes out before the time", value)
		}
		// Another connection goes on.
		if after, _, err := store.Enter(t.Context(), "own:2", "x", 5, false, PlaceTTL); err != nil || after > 0 {
			t.Errorf("%q: another organization waits", value)
		}
	}
}

func TestGateway_TimeForAnAnswer(t *testing.T) {
	for want, s := range map[time.Duration]Spec{
		60 * time.Second:  {Provider: "claude", APIKey: "k"},
		120 * time.Second: {Provider: ProviderAnthropicCompatible, Model: "m", BaseURL: gatewayURL},
		6 * time.Minute:   {Provider: ProviderOpenAICompatible, Model: "m", BaseURL: gatewayURL, AnswerTime: 6 * time.Minute},
		20 * time.Second:  {Provider: "openai", APIKey: "k", AnswerTime: 20 * time.Second},
		8 * time.Minute:   {Provider: ProviderGeminiCompatible, Model: "m", BaseURL: gatewayURL, AnswerTime: 8 * time.Minute},
		7 * time.Minute:   {Provider: ProviderOpenAIResponses, Model: "m", BaseURL: gatewayURL, AnswerTime: 7 * time.Minute},
	} {
		p, err := newFactory().BuildPlatformProvider(s)
		if err != nil {
			t.Fatal(err)
		}
		var c *http.Client
		switch p := p.(type) {
		case *ClaudeProvider:
			c = p.httpClient
		case *OpenAIProvider:
			c = p.httpClient
		case *ResponsesProvider:
			c = p.httpClient
		case *GeminiProvider:
			c = p.httpClient
		}
		if c.Timeout != want {
			t.Errorf("%s: %s, want %s", s.Provider, c.Timeout, want)
		}
		// The callers' own limits follow it through every wrapper.
		w := WithPlaces(newRateLimitedProvider(p, newRPMLimiter(1), 1, 0), NewMemoryPlaces(), "x", 1)
		if got := AnswerTime(w); got != s.AnswerTime {
			t.Errorf("%s: callers see %s", s.Provider, got)
		}
	}
}
