package llm

import (
	"context"
	"encoding/json"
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
	signIn     string
	extra      extraHeaders
	answers    time.Duration
	httpClient *http.Client
	maxRetries int
	retryWait  time.Duration // 0: one second
	shapes     *shapeMemory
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

func (p *OpenAIProvider) answerTime() time.Duration { return p.answers }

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
		Role:    roleUser,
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

	// A server that does not take one of three parameters says so: once each, the
	// request is sent again in the form it takes, and the next ones start with it.
	return p.shapes.fit(ctx, p.extra.shapeKey(p.endpoint, p.model), req, true, func(s requestShape) (*CompletionResponse, error) {
		s.apply(&body, maxTokens)
		return p.send(ctx, body, req)
	})
}

// apply puts a request in the form a server takes.
func (s requestShape) apply(body *openAIRequest, maxTokens int) {
	if s.noTemperature {
		body.Temperature = 0
	}
	if (s.completionTokens || s.thinks) && !s.tight {
		maxTokens += thinkingTokens
	}
	body.MaxTokens, body.MaxCompletionTokens = maxTokens, 0
	if s.completionTokens {
		body.MaxTokens, body.MaxCompletionTokens = 0, maxTokens
	}
	if s.noFormat {
		body.ResponseFormat = nil
	}
}

// send makes the call.
func (p *OpenAIProvider) send(ctx context.Context, body openAIRequest, req CompletionRequest) (*CompletionResponse, error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}
	c, header := p.call()
	respBody, err := c.post(ctx, p.endpoint, header, jsonBody)
	if err != nil {
		return spent(err, req), err
	}

	// Parse response
	var openAIResp openAIResponse
	if err := json.Unmarshal(respBody, &openAIResp); err != nil {
		return nil, fmt.Errorf("%w: %s: not in the chat completions format", ErrInvalidResponse, p.Name())
	}

	// Extract content from first choice
	if len(openAIResp.Choices) == 0 {
		res := &CompletionResponse{PromptTokens: openAIResp.Usage.PromptTokens, CompletionTokens: openAIResp.Usage.CompletionTokens, TotalTokens: openAIResp.Usage.TotalTokens}
		res.cached(openAIResp.Usage.parts())
		res.countTokens(req)
		return res, fmt.Errorf("%w: no choices in response", ErrInvalidResponse)
	}

	said := openAIResp.Choices[0].Message
	content, thinking, readable := said.text()
	finishReason := openAIResp.Choices[0].FinishReason

	res := &CompletionResponse{
		Content:          content,
		PromptTokens:     openAIResp.Usage.PromptTokens,
		CompletionTokens: openAIResp.Usage.CompletionTokens,
		TotalTokens:      openAIResp.Usage.TotalTokens,
		Model:            plainName(openAIResp.Model),
		FinishReason:     finishReason,
		StopReason:       finishReason,
	}
	res.cached(openAIResp.Usage.parts())
	res.thinkingIn(append(thinking, said.ReasoningContent, said.Reasoning)...)
	res.countTokens(req)
	if failed := readServerError([]byte(`{"error":` + string(openAIResp.Choices[0].Error) + `}`)); failed.present {
		res.Content = ""
		return res, c.insteadOfAnswer(failed)
	}
	if said.Refusal != "" {
		return res, fmt.Errorf("%w: %s", ErrRefused, p.Name())
	}
	if !readable {
		return res, fmt.Errorf("%w: %s: the answer is not text", ErrInvalidResponse, p.Name())
	}
	err = res.finish(p.Name(), req)
	return res, err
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
}

// openAIReply is the message of an answer. Its content is a text, or parts of
// which some are the model's thinking.
type openAIReply struct {
	Content json.RawMessage `json:"content"`
	Refusal string          `json:"refusal"`
	// What some servers call the model's thinking.
	ReasoningContent json.RawMessage `json:"reasoning_content"`
	Reasoning        json.RawMessage `json:"reasoning"`
}

// text is the answer without its thinking parts; false when it is neither form.
func (m openAIReply) text() (text string, thinking []json.RawMessage, ok bool) {
	if len(m.Content) == 0 || json.Unmarshal(m.Content, &text) == nil {
		return text, nil, true
	}
	var parts []struct {
		Type     string          `json:"type"`
		Text     string          `json:"text"`
		Thinking json.RawMessage `json:"thinking"`
	}
	if json.Unmarshal(m.Content, &parts) != nil {
		return "", nil, false
	}
	var b strings.Builder
	for _, p := range parts {
		switch p.Type {
		case partText:
			b.WriteString(p.Text)
		case "thinking":
			thinking = append(thinking, p.Thinking)
		}
	}
	return b.String(), thinking, true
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
	Index        int         `json:"index"`
	Message      openAIReply `json:"message"`
	FinishReason string      `json:"finish_reason"`
	// Error is what some gateways put beside the answer when the model failed.
	Error json.RawMessage `json:"error,omitempty"`
}

type openAIUsage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
	// Details are inside PromptTokens. CacheHit is what some servers call the part
	// that was read.
	Details  inputDetails `json:"prompt_tokens_details"`
	CacheHit count        `json:"prompt_cache_hit_tokens"`
}

func (u openAIUsage) parts() (read, written count) {
	if u.Details.read.n == nil {
		return u.CacheHit, u.Details.written
	}
	return u.Details.read, u.Details.written
}

// call is what every request of the connection goes with.
func (p *OpenAIProvider) call() (caller, http.Header) {
	header := p.extra.header()
	keyHeader(header, p.signIn, SignInBearer, p.apiKey)
	return caller{name: p.Name(), client: p.httpClient, retries: p.maxRetries, wait: p.retryWait, own: p.name == ProviderOpenAICompatible}, header
}
