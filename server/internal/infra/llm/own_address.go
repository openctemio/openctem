package llm

import (
	"errors"
	"fmt"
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
	endpoint string
	client   *http.Client
}

// newOwnAddress checks the configuration once more, whatever stored it. tail is
// the path of the format; a pasted address may hold it already.
func newOwnAddress(cfg OpenAICompatibleConfig, tail func(path string) string) (*ownAddress, error) {
	if cfg.Model == "" {
		return nil, fmt.Errorf("%w: model is required", ErrProviderNotConfigured)
	}
	if !ModelStaysInPath(cfg.Model) {
		return nil, fmt.Errorf("%w: not a model name", ErrInvalidProvider)
	}
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && cfg.AllowPrivate)) || u.User != nil {
		return nil, fmt.Errorf("%w: base URL is required (https)", ErrProviderNotConfigured)
	}
	signIn, err := ValidateSignIn(cfg.SignIn)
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
	return &ownAddress{signIn: signIn, endpoint: root + tail(path), client: client}, nil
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
	own, err := newOwnAddress(cfg, func(base string) string {
		base = strings.TrimSuffix(strings.TrimSuffix(base, "/messages"), "/v1")
		return base + "/v1/messages"
	})
	if err != nil {
		return nil, err
	}
	return &ClaudeProvider{name: ProviderAnthropicCompatible, endpoint: own.endpoint, signIn: own.signIn, apiKey: cfg.APIKey,
		model: cfg.Model, httpClient: own.client, maxRetries: cfg.MaxRetries}, nil
}

// requestShape is what a server turned out not to take.
type requestShape struct{ noTemperature, completionTokens, noFormat bool }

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
// refuses is left out or renamed, once each; what it takes is remembered. renames:
// the format has two names for the limit of the answer.
func (m *shapeMemory) fit(key string, jsonMode, renames bool, send func(requestShape) (*CompletionResponse, error)) (*CompletionResponse, error) {
	known := m.get(key)
	shape := known
	for {
		res, err := send(shape)
		var r *refusedCall
		errors.As(err, &r)
		switch {
		case r != nil && r.param == paramTemperature && !shape.noTemperature:
			shape.noTemperature = true
		case r != nil && r.param == paramMaxTokens && renames && !shape.completionTokens:
			shape.completionTokens = true
		case r != nil && r.param == paramFormat && jsonMode && !shape.noFormat:
			shape.noFormat = true
		default:
			if err == nil && shape != known {
				m.set(key, shape)
			}
			if res != nil {
				res.FormatRefused = jsonMode && shape.noFormat
			}
			return res, err
		}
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
