package llm

import (
	"cmp"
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
	claudeAPIURL       = "https://api.anthropic.com/v1/messages"
	claudeAPIVersion   = "2023-06-01"
	defaultClaudeModel = config.DefaultClaudeModel
)

// ClaudeProvider implements the Provider interface for Anthropic's Claude.
type ClaudeProvider struct {
	name       string // "": claude
	endpoint   string // "": Anthropic's; else an address of one's own
	signIn     string
	extra      extraHeaders
	answers    time.Duration
	apiKey     string
	model      string
	httpClient *http.Client
	maxRetries int
	retryWait  time.Duration // 0: one second
}

// ClaudeConfig holds configuration for Claude provider.
type ClaudeConfig struct {
	APIKey     string
	Model      string
	Timeout    time.Duration
	MaxRetries int
}

// NewClaudeProvider creates a new Claude provider.
func NewClaudeProvider(cfg ClaudeConfig) (*ClaudeProvider, error) {
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("%w: API key is required", ErrProviderNotConfigured)
	}

	model := cfg.Model
	if model == "" {
		model = defaultClaudeModel
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = 3
	}

	return &ClaudeProvider{
		apiKey:     cfg.APIKey,
		model:      model,
		httpClient: httpsec.SafeHTTPClient(timeout, httpsec.ForClass(httpsec.ClassAI)),
		maxRetries: maxRetries,
	}, nil
}

// Name returns the provider name.
func (p *ClaudeProvider) Name() string {
	return cmp.Or(p.name, "claude")
}

func (p *ClaudeProvider) answerTime() time.Duration { return p.answers }

// Model returns the model being used.
func (p *ClaudeProvider) Model() string {
	return p.model
}

// Validate checks if the configuration is valid.
func (p *ClaudeProvider) Validate() error {
	if p.apiKey == "" && p.endpoint == "" {
		return fmt.Errorf("%w: API key is required", ErrProviderNotConfigured)
	}
	return nil
}

// Complete sends a prompt to Claude and returns the completion.
func (p *ClaudeProvider) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	maxTokens := req.MaxTokens
	if maxTokens == 0 {
		maxTokens = 2000
	}

	// req.Temperature is not sent: current models refuse a request that has one.
	body := claudeRequest{
		Model:     p.model,
		MaxTokens: maxTokens + thinkingTokens,
		Messages: []claudeMessage{
			{
				Role:    roleUser,
				Content: req.UserPrompt,
			},
		},
	}

	if req.SystemPrompt != "" {
		body.System = req.SystemPrompt
	}

	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	c, header := p.call()
	respBody, err := c.post(ctx, cmp.Or(p.endpoint, claudeAPIURL), header, jsonBody)
	if err != nil {
		return spent(err, req), err
	}

	// Parse response
	var claudeResp claudeResponse
	if err := json.Unmarshal(respBody, &claudeResp); err != nil {
		return nil, fmt.Errorf("%w: %s: not in the Messages format", ErrInvalidResponse, p.Name())
	}

	// Extract content
	var contentBuilder strings.Builder
	for _, block := range claudeResp.Content {
		if block.Type == partText {
			contentBuilder.WriteString(block.Text)
		}
	}
	content := contentBuilder.String()

	usage := claudeResp.Usage
	input := usage.InputTokens + usage.CacheRead.orZero() + usage.CacheWritten.orZero()
	res := &CompletionResponse{
		Content:          content,
		PromptTokens:     input,
		CompletionTokens: usage.OutputTokens,
		TotalTokens:      input + usage.OutputTokens,
		Model:            plainName(claudeResp.Model),
		FinishReason:     claudeResp.StopReason,
		StopReason:       claudeResp.StopReason,
	}
	res.cached(usage.CacheRead, usage.CacheWritten)
	res.countTokens(req)
	if len(claudeResp.Content) == 0 && claudeResp.StopReason == "" {
		return res, fmt.Errorf("%w: %s: no answer in the response", ErrInvalidResponse, p.Name())
	}
	err = res.finish(p.Name(), req)
	return res, err
}

// Claude API request/response structures

type claudeRequest struct {
	Model     string          `json:"model"`
	MaxTokens int             `json:"max_tokens"`
	System    string          `json:"system,omitempty"`
	Messages  []claudeMessage `json:"messages"`
}

type claudeMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type claudeResponse struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	Role         string         `json:"role"`
	Content      []contentBlock `json:"content"`
	Model        string         `json:"model"`
	StopReason   string         `json:"stop_reason"`
	StopSequence *string        `json:"stop_sequence"`
	Usage        claudeUsage    `json:"usage"`
}

type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// claudeUsage: InputTokens leaves out what was read from the cache or written to it.
type claudeUsage struct {
	InputTokens  int   `json:"input_tokens"`
	CacheRead    count `json:"cache_read_input_tokens"`
	CacheWritten count `json:"cache_creation_input_tokens"`
	OutputTokens int   `json:"output_tokens"`
}

// call is what every request of the connection goes with.
func (p *ClaudeProvider) call() (caller, http.Header) {
	header := p.extra.header()
	header.Set("Anthropic-Version", claudeAPIVersion)
	keyHeader(header, p.signIn, usualSignIn(ProviderAnthropicCompatible), p.apiKey)
	return caller{name: p.Name(), client: p.httpClient, retries: p.maxRetries, wait: p.retryWait, own: p.endpoint != ""}, header
}
