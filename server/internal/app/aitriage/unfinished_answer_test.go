package aitriage

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// replyLLM returns one fixed reply.
type replyLLM struct {
	fakeLLM
	res *llm.CompletionResponse
}

func (r *replyLLM) Complete(context.Context, llm.CompletionRequest) (*llm.CompletionResponse, error) {
	r.calls++
	return r.res, r.err
}

// An answer that was cut off, refused, or that no model gave is no verdict:
// the triage says why, stores nothing of the text, is not tried again, and the
// tokens it cost are counted.
func TestAITriage_AnUnfinishedAnswerIsNoVerdict(t *testing.T) {
	used := func(text, stop string) *llm.CompletionResponse {
		return &llm.CompletionResponse{Content: text, StopReason: stop, FinishReason: stop, PromptTokens: 10, CompletionTokens: 10, TotalTokens: 20}
	}
	missing := fmt.Errorf("%w: status 404", llm.ErrModelNotAvailable)
	for name, tc := range map[string]struct {
		mode   tenant.AIMode
		res    *llm.CompletionResponse
		err    error
		code   string
		tokens int64
	}{
		"cut before any text":              {res: used("", "max_tokens"), code: FailAnswerCut, tokens: 20},
		"cut, half a JSON":                 {res: used(`{"severity_assessment":"info","summ`, "max_tokens"), code: FailAnswerCut, tokens: 20},
		"cut, and it still reads as JSON":  {res: used(validTriageJSON, "max_tokens"), code: FailAnswerCut, tokens: 20},
		"cut, another provider's word":     {res: used(validTriageJSON, "length"), code: FailAnswerCut, tokens: 20},
		"refused":                          {res: used("", "refusal"), err: llm.ErrRefused, code: FailContentBlocked, tokens: 20},
		"refused after some text":          {res: used(validTriageJSON, "refusal"), err: llm.ErrRefused, code: FailContentBlocked, tokens: 20},
		"the platform's model is gone":     {err: missing, code: FailPlatformModelNotAvailable},
		"the organization's model is gone": {mode: tenant.AIModeBYOK, err: missing, code: FailModelNotAvailable},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			h := newEgressHarness(t)
			if tc.mode != "" {
				h.ai.s.Mode, h.ai.s.Provider, h.ai.s.APIKey = tc.mode, tenant.LLMProviderClaude, "ciphertext"
			}
			mem := &memBudget{limit: 1000, used: map[shared.ID]int64{}}
			h.svc.SetBudgetService(NewBudgetService(mem, BudgetServiceConfig{Enabled: true, DefaultTokensPerMonth: 1000}, logger.NewNop()))
			model := &replyLLM{fakeLLM: fakeLLM{err: tc.err}, res: tc.res}
			h.svc.llmFactory = fakeFactory{p: model}
			f := h.finding(t, vulnerability.FindingSourceDAST, nil)
			row := h.pendingRow(t, f)

			err := h.svc.ProcessTriage(aitriagedom.WithRetriesLeft(ctx, true), row.ID(), h.tenantID, f.ID())
			require.ErrorIs(t, err, aitriagedom.ErrTriageFailed, "it is final: another try gets the same answer")
			require.Equal(t, aitriagedom.TriageStatusFailed, row.Status())
			require.Equal(t, tc.code, row.ErrorMessage())
			require.Empty(t, row.SeverityAssessment())
			require.Empty(t, row.AnalysisSummary())
			require.Empty(t, row.RawResponse())
			require.Equal(t, 1, model.calls)
			require.Equal(t, tc.tokens, mem.used[h.tenantID])

			got := h.svc.toTriageResultResponse(row)
			require.Equal(t, tc.code, got.ErrorCode)
			require.Equal(t, "fake-model", got.LLMModel, "the person sees which model it was")
		})
	}
}
