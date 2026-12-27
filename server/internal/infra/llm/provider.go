// Package llm provides abstractions for Large Language Model providers.
package llm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Provider is the interface for LLM providers (Claude, OpenAI, etc.).
type Provider interface {
	// Complete sends a prompt and returns the completion. When the question was
	// sent and there is no answer to use, a response is returned with the error,
	// for the tokens it cost. Its Content is never an answer then.
	Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error)

	// Name returns the provider name for logging.
	Name() string

	// Model returns the model being used.
	Model() string

	// Validate checks if the configuration is valid.
	Validate() error
}

// CompletionRequest represents a request to the LLM.
type CompletionRequest struct {
	// SystemPrompt is the system/instruction prompt.
	SystemPrompt string

	// UserPrompt is the user's input prompt.
	UserPrompt string

	// MaxTokens is the maximum tokens in the response.
	MaxTokens int

	// Temperature controls randomness (0.0-1.0).
	Temperature float64

	// JSONMode requests structured JSON output.
	JSONMode bool

	// Once: an answer cut by the model's thinking is not asked for again.
	Once bool

	// Metadata for tracking.
	Metadata map[string]string
}

// CompletionResponse represents a response from the LLM.
type CompletionResponse struct {
	// Content is the generated text.
	Content string

	// PromptTokens is the number of tokens in the prompt: the whole input, also what
	// the provider had in its cache or put there.
	PromptTokens int

	// CacheRead and CacheWritten are the parts of PromptTokens that came from the
	// provider's cache and that it put there; nil: it did not say. Never add them.
	// SECURITY: on a connection of several organizations they can tell one what
	// another one asked; do not show them to an organization there.
	CacheRead, CacheWritten *int

	// CompletionTokens is the number of tokens in the response.
	CompletionTokens int

	// TotalTokens is PromptTokens + CompletionTokens.
	TotalTokens int

	// UsageEstimated: the server did not report the tokens. The numbers above are
	// our estimate, so a limit still holds.
	UsageEstimated bool

	// FormatRefused: the server does not take the JSON option. The answer was
	// asked for without it.
	FormatRefused bool

	// Model is the actual model used (may differ from requested).
	Model string

	// FinishReason indicates why the response ended.
	FinishReason string

	// StopReason is provider-specific stop information.
	StopReason string

	// thought: the model was thinking before its answer; thinking is the length of
	// what a server sent of it in a field of its own.
	thought  bool
	thinking int
}

// thinkingTokens is room on top of the answer a caller asks for: current models
// think first, and that counts toward the same limit.
const thinkingTokens = 6000

// MaxAnswer is the longest answer that is read, in bytes. The usual limit of
// tokens gives some 20,000.
const MaxAnswer = 256 << 10

// Cut reports an answer that stopped at the token limit, or that is longer than
// MaxAnswer: its text is empty or not whole, however well it reads. SECURITY:
// nothing of a too long answer is read, so no part of it can pass for the whole.
func (r *CompletionResponse) Cut() bool {
	if r == nil {
		return false
	}
	if len(r.Content) > MaxAnswer {
		return true
	}
	switch strings.ToLower(r.StopReason) {
	case "max_tokens", "max_output_tokens", "length", "model_length", "model_context_window_exceeded":
		return true
	}
	return false
}

// ProviderType represents supported LLM provider types.
type ProviderType string

const (
	ProviderTypeClaude           ProviderType = "claude"
	ProviderTypeOpenAI           ProviderType = "openai"
	ProviderTypeOpenAICompatible ProviderType = ProviderOpenAICompatible
	ProviderTypeGemini           ProviderType = "gemini"

	ProviderTypeAnthropicCompatible ProviderType = ProviderAnthropicCompatible
	ProviderTypeOpenAIResponses     ProviderType = ProviderOpenAIResponses
	ProviderTypeGeminiCompatible    ProviderType = ProviderGeminiCompatible
)

// IsValid checks if the provider type is valid.
func (p ProviderType) IsValid() bool {
	switch p {
	case ProviderTypeClaude, ProviderTypeOpenAI, ProviderTypeOpenAICompatible, ProviderTypeAnthropicCompatible,
		ProviderTypeOpenAIResponses, ProviderTypeGemini, ProviderTypeGeminiCompatible:
		return true
	}
	return false
}

// ProviderConfig holds configuration for creating a provider.
type ProviderConfig struct {
	Type       ProviderType
	APIKey     string
	Model      string
	BaseURL    string // Only for openai_compatible
	Timeout    int    // Timeout in seconds
	MaxRetries int
}

// transportError classifies an error of the HTTP client. The cause is for the
// log; what people read is a code made from the class. An address that is
// refused or does not exist stays as it is: waiting does not change it.
func transportError(ctx context.Context, err error) error {
	var (
		netErr  net.Error
		dnsErr  *net.DNSError
		certErr *tls.CertificateVerificationError
	)
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return ErrContextCanceled
	case ctx.Err() != nil, errors.As(err, &netErr) && netErr.Timeout():
		return errors.Join(ErrTimeout, err)
	case errors.As(err, &certErr):
		return errors.Join(ErrCertificate, err)
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound, strings.Contains(err.Error(), "ssrf guard"):
		return err
	}
	return errors.Join(errNoConnection, err)
}

// Errors
var (
	ErrProviderNotConfigured = fmt.Errorf("llm provider not configured")
	ErrInvalidProvider       = fmt.Errorf("invalid llm provider")
	ErrRateLimited           = fmt.Errorf("llm rate limited")
	// errOwnLimit: this platform's own minute limit, not the provider's answer.
	errOwnLimit           = fmt.Errorf("%w here", ErrRateLimited)
	ErrContextCanceled    = fmt.Errorf("context canceled")
	ErrInvalidResponse    = fmt.Errorf("invalid llm response")
	ErrTokenLimitExceeded = fmt.Errorf("token limit exceeded")
	// ErrRefused: the provider declined the content. Asking again does not help.
	ErrRefused = fmt.Errorf("llm provider refused the request")
	// ErrConnectionChanged: the platform's model is not the one the request was
	// prepared for (its address or its mark as internal changed). Nothing was sent.
	ErrConnectionChanged = fmt.Errorf("llm connection changed: %w", errNotSent)
	// errNotSent: the call ended here, before the provider. It says nothing
	// about the provider.
	errNotSent = fmt.Errorf("nothing was sent")
	// ErrModelNotAvailable: the provider does not have the model (it was retired
	// or never existed) or the key may not use it.
	ErrModelNotAvailable = fmt.Errorf("llm model not available")
	// ErrAuthFailed: the server refused the key, or wants one.
	ErrAuthFailed = fmt.Errorf("llm provider refused the key")
	// ErrAccessDenied: the key may not use this, or a rule of a gateway blocked it.
	ErrAccessDenied = fmt.Errorf("llm provider denied access")
	// ErrQuota: the account behind the connection has no credit left.
	ErrQuota = fmt.Errorf("llm provider quota used up")
	// ErrWrongAddress: nothing answers in this format at the address.
	ErrWrongAddress = fmt.Errorf("llm address does not answer in this format")
	// ErrNotAnAIAnswer: something else answered, often a sign-in page or a proxy.
	ErrNotAnAIAnswer = fmt.Errorf("llm address answered with something else")
	// ErrInputTooLarge: the question is too long for the model.
	ErrInputTooLarge = fmt.Errorf("llm question too long")
	// ErrCertificate: the certificate of the address is not trusted.
	ErrCertificate = fmt.Errorf("llm address certificate not trusted")
	// ErrNotSupported: the server does not take the request as we have to send it.
	ErrNotSupported = fmt.Errorf("llm server does not take the request")
	// ErrTimeout: no answer within the time limit. The question may still be
	// worked on at the provider, so it is not sent again at once.
	ErrTimeout = fmt.Errorf("llm provider timeout")
	// ErrUnavailable: the provider cannot be reached or is overloaded. It says
	// nothing about the question.
	ErrUnavailable = fmt.Errorf("llm provider unavailable")
)
