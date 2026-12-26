package llm

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ResponsesProvider speaks the OpenAI Responses API.
type ResponsesProvider struct {
	endpoint   string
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

// NewResponsesProvider creates a provider for a server that speaks the Responses
// API at the address in cfg.
func NewResponsesProvider(cfg OpenAICompatibleConfig) (*ResponsesProvider, error) {
	cfg.setDefaults()
	own, err := newOwnAddress(ProviderOpenAIResponses, cfg, func(base string) string {
		return strings.TrimSuffix(base, "/responses") + "/responses"
	})
	if err != nil {
		return nil, err
	}
	return &ResponsesProvider{endpoint: own.endpoint, signIn: own.signIn, extra: own.extra, apiKey: cfg.APIKey,
		model: cfg.Model, httpClient: own.client, maxRetries: cfg.MaxRetries}, nil
}

// Name returns the provider name.
func (p *ResponsesProvider) Name() string { return ProviderOpenAIResponses }

// Model returns the model being used.
func (p *ResponsesProvider) Model() string { return p.model }

// Validate checks if the configuration is valid. The key is optional at an own address.
func (p *ResponsesProvider) Validate() error { return nil }

func (p *ResponsesProvider) answerTime() time.Duration { return p.answers }

// Complete sends a question and returns the answer.
func (p *ResponsesProvider) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	// The limit counts the model's thinking too.
	body := responsesRequest{Model: p.model, MaxOutputTokens: cmp.Or(req.MaxTokens, 2000) + thinkingTokens}
	// Our instructions are a message of their own role and not the "instructions"
	// field: the JSON option needs the word JSON in "input", and they have it.
	if req.SystemPrompt != "" {
		body.Input = append(body.Input, responsesInput{Role: "system", Content: req.SystemPrompt})
	}
	body.Input = append(body.Input, responsesInput{Role: roleUser, Content: req.UserPrompt})

	return p.shapes.fit(ctx, p.extra.shapeKey(p.endpoint, p.model), req, false, func(s requestShape) (*CompletionResponse, error) {
		body.Temperature, body.Text = 0, nil
		if !s.noTemperature {
			body.Temperature = cmp.Or(req.Temperature, 0.3)
		}
		if req.JSONMode && !s.noFormat {
			body.Text = &responsesText{Format: openAIResponseFormat{Type: "json_object"}}
		}
		return p.send(ctx, body, req)
	})
}

func (p *ResponsesProvider) send(ctx context.Context, body responsesRequest, req CompletionRequest) (*CompletionResponse, error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}
	c, header := p.call()
	respBody, err := c.post(ctx, p.endpoint, header, jsonBody)
	if err != nil {
		return spent(err, req), err
	}
	var r responsesResponse
	if err := json.Unmarshal(respBody, &r); err != nil {
		return nil, fmt.Errorf("%w: %s: not in the Responses format", ErrInvalidResponse, p.Name())
	}
	res := &CompletionResponse{PromptTokens: r.Usage.InputTokens, CompletionTokens: r.Usage.OutputTokens,
		TotalTokens: r.Usage.TotalTokens, Model: plainName(r.Model)}
	res.cached(r.Usage.Details.read, r.Usage.Details.written)
	refused := false
	var text strings.Builder
	for _, item := range r.Output {
		// Commentary is what the model says before its answer.
		if item.Type != "message" || item.Phase == "commentary" {
			continue
		}
		for _, part := range item.Content {
			switch part.Type {
			case "output_text":
				text.WriteString(part.Text)
			case "refusal":
				refused = true
			}
		}
	}
	res.Content = text.String()
	res.StopReason = r.ended()
	res.FinishReason = res.StopReason
	res.countTokens(req)
	switch {
	case refused:
		return res, fmt.Errorf("%w: %s", ErrRefused, p.Name())
	case r.Output == nil:
		return res, fmt.Errorf("%w: %s: no output", ErrInvalidResponse, p.Name())
	}
	err = res.finish(p.Name(), req)
	return res, err
}

type responsesRequest struct {
	Model           string           `json:"model"`
	Input           []responsesInput `json:"input"`
	MaxOutputTokens int              `json:"max_output_tokens"`
	Temperature     float64          `json:"temperature,omitempty"`
	Text            *responsesText   `json:"text,omitempty"`
	// Store is always sent and always false. SECURITY: without it the provider
	// keeps question and answer for at least 30 days. A server that refuses it gets
	// no question.
	Store bool `json:"store"`
}

type responsesInput struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type responsesText struct {
	Format openAIResponseFormat `json:"format"`
}

type responsesResponse struct {
	Status     string `json:"status"`
	Model      string `json:"model"`
	Incomplete struct {
		Reason string `json:"reason"`
	} `json:"incomplete_details"`
	Output []struct {
		Type    string `json:"type"`
		Phase   string `json:"phase"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
		TotalTokens  int `json:"total_tokens"`
		// Details are inside InputTokens.
		Details inputDetails `json:"input_tokens_details"`
	} `json:"usage"`
}

// ended is why the answer ended, in the words the other formats use.
func (r responsesResponse) ended() string {
	switch r.Status {
	case "incomplete":
		return plainName(cmp.Or(r.Incomplete.Reason, r.Status))
	case "failed":
		return "error"
	}
	return plainName(r.Status)
}

// call is what every request of the connection goes with.
func (p *ResponsesProvider) call() (caller, http.Header) {
	header := p.extra.header()
	keyHeader(header, p.signIn, SignInBearer, p.apiKey)
	return caller{name: p.Name(), client: p.httpClient, retries: p.maxRetries, wait: p.retryWait, own: true}, header
}
