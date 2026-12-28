package llm

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// caller sends one question to a model server and says what became of it. The
// providers differ in the body they send and read; everything around it (retries,
// what a status means, whose text may be shown) is here, once.
type caller struct {
	name   string
	client *http.Client
	// retries is how often a question is sent again after a server that was not
	// there for a moment, wait the pause before it (0: one second).
	retries int
	wait    time.Duration
	// own: an address the administrator entered. SECURITY: its texts can carry
	// anything, so they decide what we do and are never shown or logged.
	own bool
}

// longestInnerWait is how long a call waits by itself when the server names a
// time. Anything longer is the queue's business.
const longestInnerWait = 2 * time.Second

// refusedCall is an answer that is not one: the class of the error, and what the
// server said about it.
type refusedCall struct {
	class error
	text  string        // ours, or a fixed provider's
	param string        // the parameter the server does not take
	told  time.Duration // how long the server wants to be left alone
	sent  bool          // the question reached the model: it is paid for
	again bool          // sending it again may help
}

func (e *refusedCall) Error() string { return e.text }
func (e *refusedCall) Unwrap() error { return e.class }

// toldToWait is how long the server behind err asked to be left alone.
func toldToWait(err error) time.Duration {
	var r *refusedCall
	if errors.As(err, &r) {
		return r.told
	}
	return 0
}

// wasSent reports that the question behind err reached the model.
func wasSent(err error) bool {
	var r *refusedCall
	return errors.As(err, &r) && r.sent
}

// post sends body and returns the JSON object of a successful answer. Without a body
// it reads the address.
func (c caller) post(ctx context.Context, url string, header http.Header, body []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		answer, err := c.once(ctx, url, header, body)
		if err == nil {
			return answer, nil
		}
		var r *refusedCall
		if !errors.As(err, &r) || !r.again || r.told > longestInnerWait || attempt >= c.retries {
			return nil, err
		}
		next := attempt + 1
		select {
		case <-ctx.Done():
			return nil, ErrContextCanceled
		case <-time.After(max(time.Duration(next*next)*cmp.Or(c.wait, time.Second), r.told)):
		}
	}
}

func (c caller) once(ctx context.Context, url string, header http.Header, body []byte) ([]byte, error) {
	// A request is used up by the first try, so each try has its own.
	var written atomic.Bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(i httptrace.WroteRequestInfo) {
		written.Store(i.Err == nil)
	}})
	method := http.MethodPost
	if body == nil {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(traced, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header = header.Clone()
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		err = transportError(ctx, err)
		return nil, &refusedCall{class: err, text: err.Error(), again: errors.Is(err, ErrUnavailable),
			sent: written.Load() && (errors.Is(err, ErrTimeout) || errors.Is(err, ErrContextCanceled))}
	}
	defer resp.Body.Close()
	answer, err := httpsec.ReadLimited(resp.Body, httpsec.MaxResponseBytes)
	if resp.StatusCode != http.StatusOK {
		// Half an error page still has its status.
		return nil, c.refusal(resp, answer)
	}
	if err != nil {
		if err = transportError(ctx, err); errors.Is(err, ErrTimeout) || errors.Is(err, ErrContextCanceled) {
			return nil, &refusedCall{class: err, text: err.Error(), sent: true}
		}
		if errors.Is(err, httpsec.ErrBodyTooLarge) {
			return nil, &refusedCall{class: ErrInvalidResponse, text: fmt.Sprintf("%v: %s: the answer is too long", ErrInvalidResponse, c.name), sent: true}
		}
		// The connection, or this one question: like an error of the server.
		return nil, &refusedCall{class: errServer, text: fmt.Sprintf("%v: %s: the answer broke off", errServer, c.name), sent: true}
	}
	answer = bytes.TrimSpace(answer)
	if !bytes.HasPrefix(answer, []byte("{")) {
		return nil, &refusedCall{class: ErrNotAnAIAnswer, text: fmt.Sprintf("%v: %s", ErrNotAnAIAnswer, c.name)}
	}
	if !json.Valid(answer) {
		return nil, &refusedCall{class: ErrInvalidResponse, text: fmt.Sprintf("%v: %s: not JSON", ErrInvalidResponse, c.name), sent: true}
	}
	// Some gateways report the failure of the model behind them with status 200.
	if said := readServerError(answer); said.present {
		return nil, c.insteadOfAnswer(said)
	}
	return answer, nil
}

// insteadOfAnswer is an error that came with status 200.
func (c caller) insteadOfAnswer(said serverSays) *refusedCall {
	class := ErrUnavailable
	switch {
	case said.is(quotaCodes):
		class = ErrQuota
	case said.is(contentCodes):
		class = ErrRefused
	case said.is([]string{"rate_limit_exceeded"}):
		class = ErrRateLimited
	}
	if code, err := strconv.Atoi(said.code); err == nil && code >= http.StatusBadRequest && code < 600 {
		class = c.classOf(code, said)
	}
	return &refusedCall{class: class, text: fmt.Sprintf("%v: %s: an error in place of an answer", class, c.name), sent: true}
}

// refusal is what an answer with another status than 200 means.
func (c caller) refusal(resp *http.Response, body []byte) *refusedCall {
	said := readServerError(body)
	r := &refusedCall{class: c.classOf(resp.StatusCode, said), told: retryAfter(resp.Header.Get("Retry-After"), time.Now())}
	r.text = fmt.Sprintf("%v: %s: status %d", r.class, c.name, resp.StatusCode)
	if !c.own && said.message != "" {
		r.text = fmt.Sprintf("%v: %s API error: %s - %s", r.class, c.name, cmp.Or(said.kind, said.code), said.message)
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		if !errors.Is(r.class, ErrInputTooLarge) {
			r.param = said.refusedParameter()
		}
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		// The model may still work on it: sending it again adds to the load.
		r.sent = true
	}
	r.again = !r.sent && !strings.EqualFold(resp.Header.Get("X-Should-Retry"), "false") &&
		(errors.Is(r.class, ErrRateLimited) || (resp.StatusCode >= 500 && !errors.Is(r.class, ErrQuota)))
	return r
}

var (
	quotaCodes = []string{"insufficient_quota", "credit_balance_exhausted", "credit_balance_too_low", "billing_error",
		"billing_hard_limit_reached", "payment_required", "budget_exceeded"}
	contentCodes = []string{"content_filter", "content_policy_violation", "responsibleaipolicyviolation"}
	tooLongCodes = []string{"context_length_exceeded", "context_window_exceeded", "request_too_large", "exceed_context_size_error"}
	tooLongTexts = []string{"maximum context length", "context length exceeded", "prompt is too long", "exceeds the context", "exceed context",
		"available context size", "context length is only", "longer than the model's context length"}
	loadingTexts = []string{"loading model", "loading the model", "model is loading", "currently loading", "still loading"}
)

// errServer: the server failed while it had the question.
var errServer = errors.New("server error")

// classOf reads a status together with the code and text of the error. A code is
// more exact than a status; a text is used only where servers have no code.
func (c caller) classOf(status int, said serverSays) error {
	model := strings.Contains(said.lower(), "model")
	switch {
	case said.is(quotaCodes), strings.Contains(said.lower(), "credit balance is too low"):
		return ErrQuota
	case status < 500 && said.is(contentCodes):
		return ErrRefused
	case status < 500 && (said.is(tooLongCodes) || said.has(tooLongTexts)):
		return ErrInputTooLarge
	}
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		if said.is([]string{"model_not_found"}) || strings.Contains(said.lower(), "invalid model") {
			return ErrModelNotAvailable
		}
		if strings.Contains(said.lower(), "api key not valid") { // Google says so with a 400
			return ErrAuthFailed
		}
		return ErrNotSupported
	case http.StatusUnauthorized:
		return ErrAuthFailed
	case http.StatusPaymentRequired:
		return ErrQuota
	case http.StatusForbidden:
		return ErrAccessDenied
	case http.StatusNotFound:
		if said.is([]string{"model_not_found"}) || (said.present && (model || !c.own)) {
			return ErrModelNotAvailable
		}
		return ErrWrongAddress
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return ErrTimeout
	case http.StatusRequestEntityTooLarge:
		return ErrInputTooLarge
	case http.StatusTooManyRequests:
		return ErrRateLimited
	}
	switch {
	case status == http.StatusInternalServerError, status == http.StatusNotImplemented:
		// It may be this one question's doing.
		return errServer
	case status == http.StatusServiceUnavailable && said.has(loadingTexts):
		return errModelLoading
	case status > http.StatusInternalServerError:
		return ErrUnavailable
	case status >= 300 && status < 400, status == http.StatusMethodNotAllowed, status == http.StatusGone, status < 300:
		return ErrWrongAddress
	}
	return ErrNotSupported
}

// serverSays is the error of a server, whatever shape it has.
type serverSays struct {
	present                    bool
	kind, code, param, message string
}

// readServerError reads {"error":{…}}, {"error":"…"}, {"message":…} and
// {"detail":…}; codes come as text or as a number.
func readServerError(body []byte) serverSays {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return serverSays{}
	}
	text := func(m map[string]json.RawMessage, key string) string {
		var s string
		if json.Unmarshal(m[key], &s) == nil {
			return s
		}
		var n json.Number
		if json.Unmarshal(m[key], &n) == nil {
			return n.String()
		}
		return ""
	}
	if raw, ok := top["error"]; ok && string(raw) != "null" {
		var in map[string]json.RawMessage
		if json.Unmarshal(raw, &in) == nil {
			return serverSays{present: true, kind: cmp.Or(text(in, "type"), text(in, "status")), code: text(in, "code"), param: text(in, "param"), message: text(in, "message")}
		}
		return serverSays{present: true, kind: text(top, "type"), code: text(top, "code"), message: text(top, "error")}
	}
	// An answer has neither of these beside its text.
	_, choices := top["choices"]
	_, content := top["content"]
	if msg := cmp.Or(text(top, "message"), text(top, "detail")); msg != "" && !choices && !content {
		return serverSays{present: true, kind: text(top, "type"), code: text(top, "code"), message: msg}
	}
	return serverSays{}
}

func (s serverSays) lower() string { return strings.ToLower(s.message) }

func (s serverSays) is(codes []string) bool {
	for _, c := range codes {
		if strings.EqualFold(s.code, c) || strings.EqualFold(s.kind, c) {
			return true
		}
	}
	return false
}

func (s serverSays) has(texts []string) bool {
	for _, t := range texts {
		if strings.Contains(s.lower(), t) {
			return true
		}
	}
	return false
}

// The parameters a request can do without, or in another form.
const (
	paramTemperature = "temperature"
	paramMaxTokens   = "max_tokens"
	paramFormat      = "response_format"
	formatInText     = "text.format"
)

// Words the formats share.
const (
	roleUser = "user"
	partText = "text"
)

// formatNames are what texts call the JSON option in the other formats.
var formatNames = []string{formatInText, "responsemimetype", "response_mime_type", "json mode"}

// refusedParameter is the one of them the server does not take. A value that is
// too high is another matter.
func (s serverSays) refusedParameter() string {
	if s.has([]string{"too large", "at most", "too high"}) {
		return ""
	}
	for _, p := range []string{paramTemperature, paramMaxTokens, paramFormat} {
		if s.param == p || strings.HasPrefix(s.param, p+".") {
			return p
		}
	}
	if s.param == partText || strings.HasPrefix(s.param, formatInText) {
		return paramFormat // its place in the Responses format
	}
	if s.param != "" {
		return ""
	}
	refuses := []string{"not support", "unsupported", "unknown", "unrecognized", "not permitted", "not allowed", "not enabled", "extra inputs"}
	for _, p := range []string{paramTemperature, paramMaxTokens, paramFormat} {
		if strings.Contains(s.lower(), p) && (s.has(refuses) || (p == paramFormat && s.has([]string{"must be"}))) {
			return p
		}
	}
	if s.has(formatNames) && s.has(refuses) {
		return paramFormat
	}
	return ""
}

// retryAfter reads the header: seconds or a date. Anything else is 0.
func retryAfter(v string, now time.Time) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		return time.Duration(min(max(s, 0), int(HoldMax/time.Second))) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(t.Sub(now), 0), HoldMax)
	}
	return 0
}

// spent is the response that goes with an error: nil when nothing reached the
// model, else what the question cost at least.
func spent(err error, req CompletionRequest) *CompletionResponse {
	if !wasSent(err) {
		return nil
	}
	res := &CompletionResponse{}
	res.countTokens(req)
	return res
}

// countTokens completes the usage. A server that reports none would make every
// limit on tokens worthless, so they are estimated then: three bytes a token is
// on the high side for most languages.
func (r *CompletionResponse) countTokens(req CompletionRequest) {
	r.PromptTokens, r.CompletionTokens = max(r.PromptTokens, 0), max(r.CompletionTokens, 0)
	r.TotalTokens = max(r.TotalTokens, r.PromptTokens+r.CompletionTokens)
	if r.TotalTokens > 0 {
		return
	}
	estimate := func(s string) int { return (len(s) + 2) / 3 }
	r.UsageEstimated, r.CacheRead, r.CacheWritten = true, nil, nil
	r.PromptTokens = max(estimate(req.SystemPrompt)+estimate(req.UserPrompt), 1)
	r.CompletionTokens = estimate(r.Content) + (r.thinking+2)/3
	r.TotalTokens = r.PromptTokens + r.CompletionTokens
}

// ended says whether an answer that stopped for this reason can be used. An
// answer cut at the limit is not an error here: Cut reports it.
func ended(name, reason string) error {
	switch strings.ToLower(reason) {
	case "", "stop", "eos", "eos_token", "end_turn", "stop_sequence", "completed", "length", "max_tokens", "max_output_tokens", "model_length", "model_context_window_exceeded":
		return nil
	case "content_filter", "refusal":
		return fmt.Errorf("%w: %s", ErrRefused, name)
	case "error":
		return fmt.Errorf("%w: %s: the model failed", ErrUnavailable, name)
	}
	return fmt.Errorf("%w: %s: the answer is not whole", ErrInvalidResponse, name)
}

// plainName is a name a server gave, safe to store and to show.
func plainName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), 128)]
}
