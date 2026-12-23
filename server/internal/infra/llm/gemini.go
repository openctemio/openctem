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
	// Gemini API endpoint format: https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent
	geminiAPIURLBase   = "https://generativelanguage.googleapis.com/v1beta/models/"
	defaultGeminiModel = config.DefaultGeminiModel
)

// GeminiProvider implements the Provider interface for Google's Gemini.
type GeminiProvider struct {
	apiKey     string
	model      string
	answers    time.Duration
	httpClient *http.Client
	maxRetries int
}

// GeminiConfig holds configuration for Gemini provider.
type GeminiConfig struct {
	APIKey     string
	Model      string
	Timeout    time.Duration
	MaxRetries int
}

// NewGeminiProvider creates a new Gemini provider.
func NewGeminiProvider(cfg GeminiConfig) (*GeminiProvider, error) {
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("%w: API key is required", ErrProviderNotConfigured)
	}

	model := cfg.Model
	if model == "" {
		model = defaultGeminiModel
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = 3
	}

	return &GeminiProvider{
		apiKey:     cfg.APIKey,
		model:      model,
		httpClient: httpsec.SafeHTTPClient(timeout, httpsec.ForClass(httpsec.ClassAI)),
		maxRetries: maxRetries,
	}, nil
}

// Name returns the provider name.
func (p *GeminiProvider) Name() string {
	return "gemini"
}

// Model returns the model being used.
func (p *GeminiProvider) Model() string {
	return p.model
}

func (p *GeminiProvider) answerTime() time.Duration { return p.answers }

// Validate checks if the configuration is valid.
func (p *GeminiProvider) Validate() error {
	if p.apiKey == "" {
		return fmt.Errorf("%w: API key is required", ErrProviderNotConfigured)
	}
	return nil
}

// Complete sends a prompt to Gemini and returns the completion.
func (p *GeminiProvider) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	maxTokens := req.MaxTokens
	if maxTokens == 0 {
		maxTokens = 2000
	}

	temperature := req.Temperature
	if temperature == 0 {
		temperature = 0.3 // Lower temperature for more deterministic responses
	}

	// Build the request body
	body := geminiRequest{
		Contents: []geminiContent{
			{
				Parts: []geminiPart{
					{Text: req.UserPrompt},
				},
			},
		},
		GenerationConfig: geminiGenerationConfig{
			MaxOutputTokens: maxTokens + thinkingTokens,
			Temperature:     temperature,
		},
	}

	// Add system instruction if provided
	if req.SystemPrompt != "" {
		body.SystemInstruction = &geminiContent{
			Parts: []geminiPart{
				{Text: req.SystemPrompt},
			},
		}
	}

	// Request JSON mode if specified
	if req.JSONMode {
		body.GenerationConfig.ResponseMimeType = "application/json"
	}

	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	// Build API URL with model. The API key goes in the x-goog-api-key header,
	// never in the query string (URLs are logged by proxies/trace tooling).
	apiURL := fmt.Sprintf("%s%s:generateContent", geminiAPIURLBase, p.model)

	c := caller{name: p.Name(), client: p.httpClient, retries: p.maxRetries}
	respBody, err := c.post(ctx, apiURL, http.Header{"X-Goog-Api-Key": {p.apiKey}}, jsonBody)
	if err != nil {
		return spent(err, req), err
	}

	// Parse response
	var geminiResp geminiResponse
	if err := json.Unmarshal(respBody, &geminiResp); err != nil {
		return nil, fmt.Errorf("%w: gemini: not in its format", ErrInvalidResponse)
	}

	// The tokens of a blocked question or answer are spent too. The total holds
	// the model's thinking, which no other field of the answer does.
	res := &CompletionResponse{Model: p.model}
	if u := geminiResp.UsageMetadata; u != nil {
		res.PromptTokens = u.PromptTokenCount
		res.CompletionTokens = max(u.TotalTokenCount-u.PromptTokenCount, u.CandidatesTokenCount)
		res.TotalTokens = res.PromptTokens + res.CompletionTokens
	}

	// Check for blocked content
	if geminiResp.PromptFeedback != nil && geminiResp.PromptFeedback.BlockReason != "" {
		return res, fmt.Errorf("%w: gemini: prompt blocked: %s", ErrRefused, geminiResp.PromptFeedback.BlockReason)
	}

	// Extract content from candidates
	if len(geminiResp.Candidates) == 0 {
		res.countTokens(req)
		return res, fmt.Errorf("%w: no candidates in response", ErrInvalidResponse)
	}

	candidate := geminiResp.Candidates[0]

	// Check finish reason
	res.FinishReason, res.StopReason = candidate.FinishReason, candidate.FinishReason
	switch candidate.FinishReason {
	case "SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "RECITATION", "SPII":
		return res, fmt.Errorf("%w: gemini: %s", ErrRefused, candidate.FinishReason)
	}

	// Extract text from content parts
	var contentBuilder strings.Builder
	if candidate.Content != nil {
		for _, part := range candidate.Content.Parts {
			contentBuilder.WriteString(part.Text)
		}
	}
	res.Content = contentBuilder.String()
	res.countTokens(req)
	return res, nil
}

// Gemini API request/response structures

type geminiRequest struct {
	Contents          []geminiContent        `json:"contents"`
	SystemInstruction *geminiContent         `json:"systemInstruction,omitempty"`
	GenerationConfig  geminiGenerationConfig `json:"generationConfig,omitempty"`
	SafetySettings    []geminiSafetySetting  `json:"safetySettings,omitempty"`
}

type geminiContent struct {
	Parts []geminiPart `json:"parts"`
	Role  string       `json:"role,omitempty"`
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiGenerationConfig struct {
	MaxOutputTokens  int     `json:"maxOutputTokens,omitzero"`
	Temperature      float64 `json:"temperature,omitzero"`
	TopP             float64 `json:"topP,omitzero"`
	TopK             int     `json:"topK,omitzero"`
	ResponseMimeType string  `json:"responseMimeType,omitempty"`
}

type geminiSafetySetting struct {
	Category  string `json:"category"`
	Threshold string `json:"threshold"`
}

type geminiResponse struct {
	Candidates     []geminiCandidate     `json:"candidates"`
	PromptFeedback *geminiPromptFeedback `json:"promptFeedback,omitempty"`
	UsageMetadata  *geminiUsageMetadata  `json:"usageMetadata,omitempty"`
}

type geminiCandidate struct {
	Content       *geminiContent       `json:"content"`
	FinishReason  string               `json:"finishReason"`
	SafetyRatings []geminiSafetyRating `json:"safetyRatings,omitempty"`
}

type geminiPromptFeedback struct {
	BlockReason   string               `json:"blockReason,omitempty"`
	SafetyRatings []geminiSafetyRating `json:"safetyRatings,omitempty"`
}

type geminiSafetyRating struct {
	Category    string `json:"category"`
	Probability string `json:"probability"`
}

type geminiUsageMetadata struct {
	PromptTokenCount     int `json:"promptTokenCount"`
	CandidatesTokenCount int `json:"candidatesTokenCount"`
	TotalTokenCount      int `json:"totalTokenCount"`
}
