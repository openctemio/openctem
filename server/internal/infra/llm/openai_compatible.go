package llm

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// ProviderOpenAICompatible is the provider kind for any server that speaks
// the OpenAI chat-completions API: Azure OpenAI's v1 endpoint, vLLM, Ollama,
// LiteLLM, OpenRouter, LM Studio and cloud gateways. The caller sets the
// base URL and the model.
const ProviderOpenAICompatible = "openai_compatible"

// ProviderAnthropicCompatible is the kind for a server or gateway that speaks the
// Anthropic Messages API at an address of one's own.
const ProviderAnthropicCompatible = "anthropic_compatible"

// ProviderOpenAIResponses is the kind for a server that speaks the OpenAI
// Responses API at an address the administrator enters, OpenAI's own included.
const ProviderOpenAIResponses = "openai_responses"

// ProviderGeminiCompatible is the kind for a server or gateway that speaks the
// Google Gemini API (generateContent) at an address of one's own.
const ProviderGeminiCompatible = "gemini_compatible"

// Ways to sign in at an address of one's own. Any other value is the name of the
// header that holds the key.
const (
	// SignInDefault is the way of the format: a bearer key for the OpenAI format,
	// x-api-key for the Anthropic format, x-goog-api-key for the Gemini format.
	SignInDefault = ""
	SignInBearer  = "bearer"
	SignInNone    = "none"
)

// OwnAddress reports a kind whose address the administrator enters.
func OwnAddress(provider string) bool {
	switch provider {
	case ProviderOpenAICompatible, ProviderAnthropicCompatible, ProviderOpenAIResponses, ProviderGeminiCompatible:
		return true
	}
	return false
}

// OpenAICompatibleConfig configures a provider with an address of one's own.
type OpenAICompatibleConfig struct {
	// BaseURL is the API root, for example https://llm.example.com/v1. The
	// chat-completions path is appended.
	BaseURL string
	// APIKey is optional: a server inside the network may not need one.
	APIKey string
	Model  string // required
	// AllowPrivate lets the base URL be on a private network (RFC1918 / ULA)
	// and use plain http. Only a platform administrator may set it; an
	// organization's URL is always public-only (https).
	AllowPrivate bool
	// SignIn is where the key goes (ValidateSignIn).
	SignIn string
	// Headers are sent beside the key (ValidateHeaders).
	Headers map[string]string
	// Roots, when set, are the only certificate authorities trusted.
	Roots      *x509.CertPool
	Timeout    time.Duration
	MaxRetries int
}

// ErrAddressNotAllowed: the platform does not connect to the host of a base URL.
var ErrAddressNotAllowed = errors.New("base URL host is not allowed")

// ValidateBaseURL checks an OpenAI-compatible base URL and returns it
// normalized (no trailing slash). It rejects a missing or non-http(s) scheme,
// plain http unless allowPrivate, credentials, query or fragment in the URL,
// "localhost" and cloud-metadata names, and a host that resolves to a blocked
// address: loopback, link-local, cloud metadata and the platform's own
// service addresses always (the same never-openable list as every outbound
// call), RFC1918 / ULA unless allowPrivate. The dialer repeats the address check at connect time
// (resolve once, dial the vetted IP), which defeats DNS rebinding.
func ValidateBaseURL(ctx context.Context, raw string, allowPrivate bool) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%w: base URL must be a full address, for example https://llm.example.com/v1", ErrInvalidProvider)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowPrivate:
	default:
		return "", fmt.Errorf("%w: base URL must use https", ErrInvalidProvider)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: base URL must not contain credentials, a query or a fragment", ErrInvalidProvider)
	}
	// The same options as the client of this address (newOwnAddress).
	opts := []httpsec.ClientOption{httpsec.ForClass(httpsec.ClassAI)}
	if allowPrivate {
		opts = append(opts, httpsec.PrivateAllowedDestination(), httpsec.PlatformChosen())
	}
	if _, err := httpsec.CheckDestination(ctx, u.String(), opts...); err != nil {
		return "", fmt.Errorf("%w: %w: %w", ErrInvalidProvider, ErrAddressNotAllowed, err)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// NewOpenAICompatibleProvider creates a provider for an OpenAI-compatible
// server. Every call goes through an SSRF-guarded client; the base URL is
// not resolved here.
func NewOpenAICompatibleProvider(cfg OpenAICompatibleConfig) (*OpenAIProvider, error) {
	cfg.setDefaults()
	own, err := newOwnAddress(ProviderOpenAICompatible, cfg, func(base string) string {
		return strings.TrimSuffix(base, "/chat/completions") + "/chat/completions"
	})
	if err != nil {
		return nil, err
	}
	return &OpenAIProvider{name: ProviderOpenAICompatible, endpoint: own.endpoint, signIn: own.signIn, extra: own.extra, apiKey: cfg.APIKey,
		model: cfg.Model, httpClient: own.client, maxRetries: cfg.MaxRetries}, nil
}
