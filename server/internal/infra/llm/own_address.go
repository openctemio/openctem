package llm

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Limits of the time for one answer.
const (
	MinAnswerTime = 10 * time.Second
	MaxAnswerTime = 10 * time.Minute
)

var headerName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// SECURITY: names that are not a place for a key. They steer the connection, say
// where a request comes from, open a cloud's metadata service, or are ours.
var (
	refusedHeaders = []string{"host", "te", "trailer", "transfer-encoding", "upgrade", "expect", "connection", "keep-alive",
		"cookie", "set-cookie", "forwarded", "via", "x-real-ip", "x-original-url", "x-rewrite-url", "x-http-method-override",
		"authorization", "user-agent", "origin", "referer", "date", "range"}
	refusedHeaderPrefixes = []string{"accept", "content-", "proxy-", "sec-", "x-forwarded", "metadata", "x-aws-ec2-metadata",
		"x-google-metadata", "anthropic-"}
)

// Limits of extra headers.
const (
	MaxExtraHeaders = 10
	maxHeaderValue  = 2048
)

// ValidateHeaders checks the extra headers of a connection and returns them as they
// are stored, names in lower case. SECURITY: the names that hold no key hold no
// extra value either, nor does the header of the key itself; an error never
// repeats a value.
func ValidateHeaders(provider, signIn string, in map[string]string) (map[string]string, error) {
	if len(in) > MaxExtraHeaders {
		return nil, fmt.Errorf("%w: at most %d extra headers", ErrInvalidProvider, MaxExtraHeaders)
	}
	if signIn == SignInDefault {
		signIn = usualSignIn(provider)
	}
	out := make(map[string]string, len(in))
	for name, value := range in {
		n, err := ValidateSignIn(name)
		if err != nil || n == SignInDefault || n == SignInBearer || n == SignInNone {
			return nil, fmt.Errorf("%w: an extra header has a name that cannot be used", ErrInvalidProvider)
		}
		if n == signIn {
			return nil, fmt.Errorf("%w: the header %s already holds the key", ErrInvalidProvider, n)
		}
		if _, twice := out[n]; twice {
			return nil, fmt.Errorf("%w: the header %s is there twice", ErrInvalidProvider, n)
		}
		// Only blanks at the ends are ours to drop: a line break is refused.
		v := strings.Trim(value, " ")
		if v == "" || len(v) > maxHeaderValue || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			return nil, fmt.Errorf("%w: the header %s needs a value of 1 to %d plain characters in one line", ErrInvalidProvider, n, maxHeaderValue)
		}
		out[n] = v
	}
	return out, nil
}

// usualSignIn is where the key goes in a format when nothing else is chosen.
func usualSignIn(provider string) string {
	switch provider {
	case ProviderAnthropicCompatible:
		return "x-api-key"
	case ProviderGeminiCompatible:
		return "x-goog-api-key"
	}
	return SignInBearer
}

// ParseHeaders reads stored headers after decryption.
func ParseHeaders(plain string) (map[string]string, error) {
	var out map[string]string
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, fmt.Errorf("%w: the extra headers do not read", ErrProviderNotConfigured)
	}
	return out, nil
}

// HeaderNames are the names of h, sorted: all that is shown of extra headers.
func HeaderNames(h map[string]string) []string { return slices.Sorted(maps.Keys(h)) }

// extraHeaders are the headers every request of a connection starts with.
type extraHeaders map[string]string

func (e extraHeaders) header() http.Header {
	h := http.Header{}
	for name, value := range e {
		h.Set(name, value)
	}
	return h
}

// shapeKey names a receiver in the memory of shapes: a header can choose one, and
// its value is a secret.
func (e extraHeaders) shapeKey(endpoint, model string) string {
	key := endpoint + "\x00" + model
	if len(e) == 0 {
		return key
	}
	raw, _ := json.Marshal(map[string]string(e)) // text always marshals, sorted by name
	sum := sha256.Sum256(raw)
	return key + "\x00" + string(sum[:])
}

// ValidateSignIn checks a way to sign in and returns it as it is stored.
func ValidateSignIn(signIn string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(signIn))
	switch s {
	case SignInDefault, SignInBearer, SignInNone:
		return s, nil
	}
	if !headerName.MatchString(s) {
		return "", fmt.Errorf("%w: not a header name", ErrInvalidProvider)
	}
	refused := slices.Contains(refusedHeaders, s)
	for _, p := range refusedHeaderPrefixes {
		refused = refused || strings.HasPrefix(s, p)
	}
	if refused {
		return "", fmt.Errorf("%w: this header cannot hold a key", ErrInvalidProvider)
	}
	return s, nil
}

// keyHeader puts the key where signIn says; byDefault is the place of the format.
func keyHeader(h http.Header, signIn, byDefault, key string) {
	if key == "" || signIn == SignInNone {
		return
	}
	if signIn == SignInDefault {
		signIn = byDefault
	}
	if signIn == SignInBearer {
		h.Set("Authorization", "Bearer "+key)
		return
	}
	h.Set(signIn, key)
}

// ownAddress is what the kinds with an address of one's own are built from.
type ownAddress struct {
	signIn   string
	extra    extraHeaders
	endpoint string
	client   *http.Client
}

// newOwnAddress checks the configuration once more, whatever stored it. tail is
// the path of the format; a pasted address may hold it already.
func newOwnAddress(provider string, cfg OpenAICompatibleConfig, tail func(path string) string) (*ownAddress, error) {
	if cfg.Model == "" {
		return nil, fmt.Errorf("%w: model is required", ErrProviderNotConfigured)
	}
	if !ModelStaysInPath(cfg.Model) {
		return nil, fmt.Errorf("%w: not a model name", ErrInvalidProvider)
	}
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !cfg.AllowPrivate)) || u.User != nil {
		return nil, fmt.Errorf("%w: base URL is required (https)", ErrProviderNotConfigured)
	}
	signIn, err := ValidateSignIn(cfg.SignIn)
	if err != nil {
		return nil, err
	}
	extra, err := ValidateHeaders(provider, signIn, cfg.Headers)
	if err != nil {
		return nil, err
	}
	opts := []httpsec.ClientOption{httpsec.ForClass(httpsec.ClassAI)}
	if cfg.Roots != nil {
		opts = append(opts, httpsec.TrustOnly(cfg.Roots))
	}
	var client *http.Client
	if cfg.AllowPrivate {
		client = httpsec.PrivateAllowedHTTPClient(cfg.Timeout, append(opts, httpsec.PlatformChosen())...)
	} else {
		client = httpsec.SafeHTTPClient(cfg.Timeout, opts...)
	}
	// A redirect could move the request (and the key) to another host.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// Only the path is looked at: a host may be called like the end of a format.
	root := u.Scheme + "://" + u.Host
	path := strings.TrimRight(strings.TrimPrefix(u.String(), root), "/")
	return &ownAddress{signIn: signIn, extra: extra, endpoint: root + tail(path), client: client}, nil
}

// ModelStaysInPath reports a model name with no part that climbs in a path. Some
// formats have the model in the address.
func ModelStaysInPath(model string) bool {
	return !slices.ContainsFunc(strings.Split(model, "/"), func(part string) bool { return part == "." || part == ".." })
}

// NewAnthropicCompatibleProvider creates a provider for a server that speaks the
// Anthropic Messages API at an address of one's own.
func NewAnthropicCompatibleProvider(cfg OpenAICompatibleConfig) (*ClaudeProvider, error) {
	cfg.setDefaults()
	own, err := newOwnAddress(ProviderAnthropicCompatible, cfg, func(base string) string {
		base = strings.TrimSuffix(strings.TrimSuffix(base, "/messages"), "/v1")
		return base + "/v1/messages"
	})
	if err != nil {
		return nil, err
	}
	return &ClaudeProvider{name: ProviderAnthropicCompatible, endpoint: own.endpoint, signIn: own.signIn, extra: own.extra, apiKey: cfg.APIKey,
		model: cfg.Model, httpClient: own.client, maxRetries: cfg.MaxRetries}, nil
}

// requestShape is what a server turned out not to take, or to need.
type requestShape struct {
	noTemperature, completionTokens, noFormat bool
	// thinks: the model thinks first, which counts toward the limit of the answer.
	thinks bool
	// tight: the room for it does not fit this question. Never remembered.
	tight bool
}

// without leaves a refused parameter out, or gives it its other name. False when
// that was done before or cannot be done.
func (s *requestShape) without(param string, jsonMode, chat bool) bool {
	switch {
	case param == paramTemperature && !s.noTemperature:
		s.noTemperature = true
	case param == paramMaxTokens && chat && !s.completionTokens:
		s.completionTokens = true
	case param == paramFormat && jsonMode && !s.noFormat:
		s.noFormat = true
	default:
		return false
	}
	return true
}

// maxShapes bounds the memory: organizations choose addresses.
const maxShapes = 1000

// shapeMemory remembers it per address and model, so that only the first of many
// questions is sent twice. It is lost with the process, which costs one question.
type shapeMemory struct {
	mu   sync.Mutex
	seen map[string]requestShape
}

func (m *shapeMemory) get(key string) requestShape {
	if m == nil {
		return requestShape{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seen[key]
}

func (m *shapeMemory) set(key string, s requestShape) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil || len(m.seen) >= maxShapes {
		m.seen = map[string]requestShape{}
	}
	m.seen[key] = s
}

// fit sends a question in the form the server behind key takes. A parameter it
// refuses is left out or renamed, once each, and an answer that was cut because
// the model was thinking is asked for once more with room for it; what it takes is
// remembered. chat: the format has two names for the limit of the answer, and no
// room for thinking in it yet.
func (m *shapeMemory) fit(ctx context.Context, key string, req CompletionRequest, chat bool, send func(requestShape) (*CompletionResponse, error)) (*CompletionResponse, error) {
	known := m.get(key)
	shape := known
	var cut *CompletionResponse
	for {
		began := time.Now()
		res, err := send(shape)
		var r *refusedCall
		errors.As(err, &r)
		switch {
		case r != nil && shape.without(r.param, req.JSONMode, chat):
			continue
		case errors.Is(err, ErrInputTooLarge) && shape.thinks && !shape.tight && cut == nil:
			shape.tight = true
			continue
		case err == nil && chat && res.thought && !shape.thinks:
			shape.thinks = true
			// With the other name of the limit the room was there already.
			if res.Cut() && !shape.completionTokens && !req.Once && timeAgain(ctx, time.Since(began)) {
				cut = res
				continue
			}
		}
		if learned := shape; err == nil || cut != nil {
			learned.tight = false
			if learned != known {
				m.set(key, learned)
			}
		}
		switch {
		case cut != nil && err != nil:
			cut.alsoPaid(res)
			res, err = cut, nil
		case cut != nil:
			res.alsoPaid(cut)
		}
		if res != nil {
			res.FormatRefused = req.JSONMode && shape.noFormat
		}
		return res, err
	}
}

// answerTimer is a provider whose connection has its own time for an answer.
type answerTimer interface{ answerTime() time.Duration }

// AnswerTime is the time for an answer an administrator chose for the connection
// behind p, 0 for the default. A caller with a limit of its own follows it.
func AnswerTime(p Provider) time.Duration {
	for {
		switch w := p.(type) {
		case *placedProvider:
			p = w.Provider
		case *rateLimitedProvider:
			p = w.Provider
		case *internalModelProvider:
			p = w.Provider
		case answerTimer:
			return w.answerTime()
		default:
			return 0
		}
	}
}

// setDefaults is for callers outside the factory.
func (c *OpenAICompatibleConfig) setDefaults() {
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	if c.MaxRetries == 0 {
		c.MaxRetries = 3
	}
}
