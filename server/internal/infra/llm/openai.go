package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

const (
	openAIAPIURL       = "https://api.openai.com/v1/chat/completions"
	defaultOpenAIModel = config.DefaultOpenAIModel
)

// OpenAIProvider implements the Provider interface for OpenAI.
type OpenAIProvider struct {
	name       string
	endpoint   string
	apiKey     string
	model      string
	httpClient *http.Client
	maxRetries int
	retryWait  time.Duration
}

// OpenAIConfig holds configuration for OpenAI provider.
type OpenAIConfig struct {
	APIKey     string
	Model      string
	Timeout    time.Duration
	MaxRetries int
}

// NewOpenAIProvider creates a new OpenAI provider.
func NewOpenAIProvider(cfg OpenAIConfig) (*OpenAIProvider, error) {
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("%w: API key is required", ErrProviderNotConfigured)
	}

	model := cfg.Model
	if model == "" {
		model = defaultOpenAIModel
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = 3
	}

	return &OpenAIProvider{
		name:       "openai",
		endpoint:   openAIAPIURL,
		apiKey:     cfg.APIKey,
		model:      model,
		httpClient: httpsec.SafeHTTPClient(timeout, httpsec.ForClass(httpsec.ClassAI)),
		maxRetries: maxRetries,
	}, nil
}

// Name returns the provider name.
func (p *OpenAIProvider) Name() string {
	if p.name == "" {
		return "openai"
	}
	return p.name
}

// Model returns the model being used.
func (p *OpenAIProvider) Model() string {
	return p.model
}

// Validate checks if the configuration is valid.
func (p *OpenAIProvider) Validate() error {
	if p.apiKey == "" && p.name != ProviderOpenAICompatible {
		return fmt.Errorf("%w: API key is required", ErrProviderNotConfigured)
	}
	return nil
}

// authorize sets the bearer key. A self-hosted OpenAI-compatible server may
// run without one.
func (p *OpenAIProvider) authorize(r *http.Request) {
	if p.apiKey != "" {
		r.Header.Set("Authorization", "Bearer "+p.apiKey)
	}
}

// Complete sends a prompt to OpenAI and returns the completion.
func (p *OpenAIProvider) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	maxTokens := req.MaxTokens
	if maxTokens == 0 {
		maxTokens = 2000
	}

	temperature := req.Temperature
	if temperature == 0 {
		temperature = 0.3 // Lower temperature for more deterministic responses
	}

	// Build messages array
	messages := make([]openAIMessage, 0, 2)

	if req.SystemPrompt != "" {
		messages = append(messages, openAIMessage{
			Role:    "system",
			Content: req.SystemPrompt,
		})
	}

	messages = append(messages, openAIMessage{
		Role:    "user",
		Content: req.UserPrompt,
	})

	// Build the request body
	body := openAIRequest{
		Model:       p.model,
		Messages:    messages,
		MaxTokens:   maxTokens,
		Temperature: temperature,
	}

	// Enable JSON mode if requested
	if req.JSONMode {
		body.ResponseFormat = &openAIResponseFormat{
			Type: "json_object",
		}
	}

	// A model that does not take one of two parameters says so: once each, the
	// request is sent again in the form it takes.
	for {
		res, refused, err := p.send(ctx, body)
		switch {
		case refused == "temperature" && body.Temperature != 0:
			body.Temperature = 0
		case refused == "max_tokens" && body.MaxTokens != 0:
			body.MaxTokens, body.MaxCompletionTokens = 0, body.MaxTokens+thinkingTokens
		default:
			return res, err
		}
	}
}

// send makes the call; refused is the parameter the provider does not take.
func (p *OpenAIProvider) send(ctx context.Context, body openAIRequest) (_ *CompletionResponse, refused string, _ error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, "", fmt.Errorf("failed to marshal request: %w", err)
	}

	// Create HTTP request
	httpReq, err := http.NewRequestWithContext(ctx, "POST", p.endpoint, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, "", fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	p.authorize(httpReq)

	// Execute with retries
	var resp *http.Response
	var lastErr error

	for attempt := 0; attempt <= p.maxRetries; attempt++ {
		if attempt > 0 {
			// Exponential backoff
			select {
			case <-ctx.Done():
				return nil, "", ErrContextCanceled
			case <-time.After(time.Duration(attempt*attempt) * time.Second):
			}

			// Need to recreate body reader for retry
			httpReq, _ = http.NewRequestWithContext(ctx, "POST", p.endpoint, bytes.NewReader(jsonBody))
			httpReq.Header.Set("Content-Type", "application/json")
			p.authorize(httpReq)
		}

		resp, lastErr = p.httpClient.Do(httpReq)
		if lastErr != nil {
			if lastErr = transportError(ctx, lastErr); !errors.Is(lastErr, ErrUnavailable) {
				break // a second try would only add to what the provider has to do
			}
			continue
		}

		// Check for rate limiting
		if resp.StatusCode == http.StatusTooManyRequests {
			resp.Body.Close()
			lastErr = ErrRateLimited
			continue
		}

		// Check for server errors (5xx) - retry these
		if resp.StatusCode >= 500 {
			resp.Body.Close()
			lastErr = serverError(resp.StatusCode)
			continue
		}

		// Success or non-retryable error
		break
	}

	if lastErr != nil {
		return nil, "", lastErr
	}
	defer resp.Body.Close()

	// Read response body
	respBody, err := httpsec.ReadLimited(resp.Body, httpsec.MaxResponseBytes)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read response: %w", err)
	}

	// Check for errors
	if resp.StatusCode != http.StatusOK {
		var errResp openAIErrorResponse
		_ = json.Unmarshal(respBody, &errResp)
		refused := ""
		if resp.StatusCode == http.StatusBadRequest {
			refused = errResp.Error.Param
		}
		if resp.StatusCode == http.StatusNotFound && (errResp.Error.Code == "model_not_found" || strings.Contains(strings.ToLower(errResp.Error.Message), "model")) {
			return nil, "", fmt.Errorf("%w: %s", ErrModelNotAvailable, p.Name())
		}
		// A self-hosted endpoint's error text is not ours to relay: it can
		// carry anything the server chooses, so only the status is reported.
		if errResp.Error.Message != "" && p.name != ProviderOpenAICompatible {
			return nil, refused, fmt.Errorf("%s API error: %s - %s", p.Name(), errResp.Error.Type, errResp.Error.Message)
		}
		return nil, refused, fmt.Errorf("%s API error: status %d", p.Name(), resp.StatusCode)
	}

	// Parse response
	var openAIResp openAIResponse
	if err := json.Unmarshal(respBody, &openAIResp); err != nil {
		return nil, "", fmt.Errorf("failed to parse response: %w", err)
	}

	// Extract content from first choice
	if len(openAIResp.Choices) == 0 {
		return nil, "", fmt.Errorf("%w: no choices in response", ErrInvalidResponse)
	}

	content := openAIResp.Choices[0].Message.Content
	finishReason := openAIResp.Choices[0].FinishReason

	res := &CompletionResponse{
		Content:          content,
		PromptTokens:     openAIResp.Usage.PromptTokens,
		CompletionTokens: openAIResp.Usage.CompletionTokens,
		TotalTokens:      openAIResp.Usage.TotalTokens,
		Model:            openAIResp.Model,
		FinishReason:     finishReason,
		StopReason:       finishReason,
	}
	if finishReason == "content_filter" || openAIResp.Choices[0].Message.Refusal != "" {
		return res, "", fmt.Errorf("%w: %s", ErrRefused, p.Name())
	}
	return res, "", nil
}

// OpenAI API request/response structures

type openAIRequest struct {
	Model     string          `json:"model"`
	Messages  []openAIMessage `json:"messages"`
	MaxTokens int             `json:"max_tokens,omitempty"`
	// MaxCompletionTokens replaces MaxTokens for the models that refuse it.
	MaxCompletionTokens int                   `json:"max_completion_tokens,omitempty"`
	Temperature         float64               `json:"temperature,omitempty"`
	ResponseFormat      *openAIResponseFormat `json:"response_format,omitempty"`
}

type openAIMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	Refusal string `json:"refusal,omitempty"`
}

type openAIResponseFormat struct {
	Type string `json:"type"` // "text" or "json_object"
}

type openAIResponse struct {
	ID      string         `json:"id"`
	Object  string         `json:"object"`
	Created int64          `json:"created"`
	Model   string         `json:"model"`
	Choices []openAIChoice `json:"choices"`
	Usage   openAIUsage    `json:"usage"`
}

type openAIChoice struct {
	Index        int           `json:"index"`
	Message      openAIMessage `json:"message"`
	FinishReason string        `json:"finish_reason"`
}

type openAIUsage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

type openAIErrorResponse struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    string `json:"code"`
		Param   string `json:"param"`
	} `json:"error"`
}
