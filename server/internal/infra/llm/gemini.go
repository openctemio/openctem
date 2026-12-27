package llm

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

const (
	// Gemini API endpoint format: https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent
	geminiAPIURLBase   = "https://generativelanguage.googleapis.com/v1beta"
	defaultGeminiModel = config.DefaultGeminiModel
)

// GeminiProvider implements the Provider interface for Google's Gemini.
type GeminiProvider struct {
	name       string // "": gemini
	base       string // "": Google's; else an address of one's own
	signIn     string
	extra      extraHeaders
	apiKey     string
	model      string
	answers    time.Duration
	httpClient *http.Client
	maxRetries int
	retryWait  time.Duration // 0: one second
	shapes     *shapeMemory
}

var (
	geminiModelPath = regexp.MustCompile(`/models(/[^/]*)?$`)
	geminiVersion   = regexp.MustCompile(`/v[0-9]+[a-z0-9]*(/|$)`)
)

// NewGeminiCompatibleProvider creates a provider for a server that speaks the
// Gemini API at an address of one's own.
func NewGeminiCompatibleProvider(cfg OpenAICompatibleConfig) (*GeminiProvider, error) {
	cfg.setDefaults()
	own, err := newOwnAddress(ProviderGeminiCompatible, cfg, func(base string) string {
		base = geminiModelPath.ReplaceAllString(base, "")
		if !geminiVersion.MatchString(base) {
			base += "/v1beta"
		}
		return base
	})
	if err != nil {
		return nil, err
	}
	return &GeminiProvider{name: ProviderGeminiCompatible, base: own.endpoint, signIn: own.signIn, extra: own.extra, apiKey: cfg.APIKey,
		model: cfg.Model, httpClient: own.client, maxRetries: cfg.MaxRetries}, nil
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
	return cmp.Or(p.name, "gemini")
}

// Model returns the model being used.
func (p *GeminiProvider) Model() string {
	return p.model
}

func (p *GeminiProvider) answerTime() time.Duration { return p.answers }

// Validate checks if the configuration is valid.
func (p *GeminiProvider) Validate() error {
	if p.apiKey == "" && p.base == "" {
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

	role := "" // Google's own address does without
	if p.base != "" {
		role = roleUser
	}
	// Build the request body
	body := geminiRequest{
		Contents: []geminiContent{
			{
				Role:  role,
				Parts: []geminiPart{{Text: req.UserPrompt}},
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

	return p.shapes.fit(ctx, p.extra.shapeKey(p.url(), p.model), req, false, func(s requestShape) (*CompletionResponse, error) {
		if s.noTemperature {
			body.GenerationConfig.Temperature = 0
		}
		if s.noFormat {
			body.GenerationConfig.ResponseMimeType = ""
		}
		return p.send(ctx, body, req)
	})
}

// url is where the model answers.
func (p *GeminiProvider) url() string {
	return cmp.Or(p.base, geminiAPIURLBase) + "/models/" + url.PathEscape(p.model) + ":generateContent"
}

func (p *GeminiProvider) send(ctx context.Context, body geminiRequest, req CompletionRequest) (*CompletionResponse, error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	// The API key goes in a header, never in the query string (URLs are logged by
	// proxies/trace tooling).
	c, header := p.call()
	respBody, err := c.post(ctx, p.url(), header, jsonBody)
	if err != nil {
		return spent(err, req), err
	}

	// Parse response
	var geminiResp geminiResponse
	if err := json.Unmarshal(respBody, &geminiResp); err != nil {
		return nil, fmt.Errorf("%w: %s: not in the Gemini format", ErrInvalidResponse, p.Name())
	}

	// The tokens of a blocked question or answer are spent too. The total holds
	// the model's thinking, which no other field of the answer does.
	res := &CompletionResponse{Model: cmp.Or(plainName(geminiResp.ModelVersion), p.model)}
	if u := geminiResp.UsageMetadata; u != nil {
		res.PromptTokens = u.PromptTokenCount
		res.CompletionTokens = max(u.TotalTokenCount-u.PromptTokenCount, u.CandidatesTokenCount)
		res.TotalTokens = res.PromptTokens + res.CompletionTokens
		res.cached(u.CachedContent, count{})
	}

	// Check for blocked content
	if geminiResp.PromptFeedback != nil && geminiResp.PromptFeedback.BlockReason != "" {
		res.countTokens(req)
		return res, fmt.Errorf("%w: %s: prompt blocked", ErrRefused, p.Name())
	}

	// Extract content from candidates
	if len(geminiResp.Candidates) == 0 {
		res.countTokens(req)
		return res, fmt.Errorf("%w: no candidates in response", ErrInvalidResponse)
	}

	candidate := geminiResp.Candidates[0]

	// Extract text from content parts
	var contentBuilder strings.Builder
	if candidate.Content != nil {
		for _, part := range candidate.Content.Parts {
			if !part.Thought {
				contentBuilder.WriteString(part.Text)
			}
		}
	}
	res.Content = contentBuilder.String()
	res.countTokens(req)

	reason := plainName(candidate.FinishReason)
	res.FinishReason, res.StopReason = reason, reason
	switch reason {
	case "SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "RECITATION", "SPII", "ESCALATION":
		return res, fmt.Errorf("%w: %s", ErrRefused, p.Name())
	}
	err = res.finish(p.Name(), req)
	return res, err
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
	Text    string `json:"text"`
	Thought bool   `json:"thought,omitempty"`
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
	ModelVersion   string                `json:"modelVersion,omitempty"`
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
	PromptTokenCount int `json:"promptTokenCount"`
	// CachedContent is inside PromptTokenCount.
	CachedContent        count `json:"cachedContentTokenCount"`
	CandidatesTokenCount int   `json:"candidatesTokenCount"`
	TotalTokenCount      int   `json:"totalTokenCount"`
}

// call is what every request of the connection goes with.
func (p *GeminiProvider) call() (caller, http.Header) {
	header := p.extra.header()
	keyHeader(header, p.signIn, usualSignIn(ProviderGeminiCompatible), p.apiKey)
	return caller{name: p.Name(), client: p.httpClient, retries: p.maxRetries, wait: p.retryWait, own: p.base != ""}, header
}
