package aitriage

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// answerWith is a good answer with one field set to something else; nil leaves
// the field out.
func answerWith(t *testing.T, field string, value any) string {
	t.Helper()
	var a map[string]any
	require.NoError(t, json.Unmarshal([]byte(validTriageJSON), &a))
	if value == nil {
		delete(a, field)
	} else {
		a[field] = value
	}
	b, err := json.Marshal(a)
	require.NoError(t, err)
	return string(b)
}

// inTurn gives its answers one after another, the last one again and again.
type inTurn struct {
	fakeLLM
	says []string
	// between runs before the second answer is asked for.
	between func()
}

func (m *inTurn) Complete(context.Context, llm.CompletionRequest) (*llm.CompletionResponse, error) {
	text := m.says[min(m.calls, len(m.says)-1)]
	if m.calls++; m.calls == 1 && m.between != nil {
		m.between()
	}
	return &llm.CompletionResponse{Content: text, PromptTokens: 10, CompletionTokens: 10, TotalTokens: 20}, nil
}

// docs/specs/ai-triage-failed-try.md, R8 and R9: an analysis without a severity,
// the reason for it or a summary is no answer. It is asked for once more, then
// the triage has failed and says why. Nothing is filled in.
func TestAITriage_AnIncompleteAnswerIsNoAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		says []string
		code string
	}{
		"no severity":                 {says: []string{answerWith(t, "severity_assessment", nil)}, code: FailAnswerIncomplete},
		"a severity that is none":     {says: []string{answerWith(t, "severity_assessment", "very bad")}, code: FailAnswerIncomplete},
		"a severity that is a number": {says: []string{answerWith(t, "severity_assessment", 3)}, code: FailAnswerIncomplete},
		"no summary":                  {says: []string{answerWith(t, "summary", nil)}, code: FailAnswerIncomplete},
		"an empty summary":            {says: []string{answerWith(t, "summary", " <br> ")}, code: FailAnswerIncomplete},
		"no reason":                   {says: []string{answerWith(t, "severity_justification", nil)}, code: FailAnswerIncomplete},
		"null":                        {says: []string{"null"}, code: FailAnswerIncomplete},
		"no JSON":                     {says: []string{"It is high."}, code: FailInvalidResponse},
		"two bad ones, the last says": {says: []string{"It is high.", answerWith(t, "summary", nil)}, code: FailAnswerIncomplete},
		"good at the second try":      {says: []string{answerWith(t, "summary", nil), validTriageJSON}},
		"another letter case":         {says: []string{answerWith(t, "severity_assessment", " High ")}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			h := newEgressHarness(t)
			mem := &memBudget{limit: 2000, used: map[shared.ID]int64{}}
			h.svc.SetBudgetService(NewBudgetService(mem, BudgetServiceConfig{Enabled: true, DefaultTokensPerMonth: 2000}, logger.NewNop()))
			model := &inTurn{says: tc.says}
			h.svc.llmFactory = fakeFactory{p: model}
			f := h.finding(t, vulnerability.FindingSourceDAST, nil)
			row := h.pendingRow(t, f)
			calls := 2
			if name == "another letter case" {
				calls = 1
			}

			err := h.svc.ProcessTriage(aitriagedom.WithRetriesLeft(ctx, true), row.ID(), h.tenantID, f.ID())
			require.Equal(t, calls, model.calls)
			require.Equal(t, int64(20*calls), mem.used[h.tenantID], "every question costs")
			if tc.code == "" {
				require.NoError(t, err)
				require.Equal(t, aitriagedom.TriageStatusCompleted, row.Status())
				require.Equal(t, "high", row.SeverityAssessment())
				require.Equal(t, "s", row.AnalysisSummary())
				require.Equal(t, 20*calls, row.PromptTokens()+row.CompletionTokens())
				return
			}
			require.ErrorIs(t, err, aitriagedom.ErrTriageFailed)
			require.Equal(t, aitriagedom.TriageStatusFailed, row.Status())
			require.Equal(t, tc.code, row.ErrorMessage())
			require.Empty(t, row.SeverityAssessment())
			require.Empty(t, row.Answer())
		})
	}
}

// SECURITY: nothing is asked a second time when AI was turned off, or the use
// case, while the model gave the first answer.
func TestAITriage_NoSecondTryAfterAStop(t *testing.T) {
	for name, stop := range map[string]func(h *egressHarness){
		"AI off": func(h *egressHarness) { h.ai.s.Mode = tenant.AIModeDisabled },
		"use case off": func(h *egressHarness) {
			h.svc.SetUseCases(fakeUseCases{set: aidom.UseCaseSetting{Mode: aidom.UseCaseOff}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEgressHarness(t)
			model := &inTurn{says: []string{"{}"}, between: func() { stop(h) }}
			h.svc.llmFactory = fakeFactory{p: model}
			f := h.finding(t, vulnerability.FindingSourceDAST, nil)
			row := h.pendingRow(t, f)
			require.ErrorIs(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()), aitriagedom.ErrTriageFailed)
			require.Equal(t, 1, model.calls)
			require.Equal(t, FailAnswerIncomplete, row.ErrorMessage())
		})
	}
}

// R10: an incomplete answer stored before is shown as it is, and never taken for
// the answer to a new request.
func TestAITriage_AnIncompleteAnswerIsNotUsedAgain(t *testing.T) {
	good := map[string]any{"severity_assessment": "medium", "severity_justification": "j", "summary": "s"}
	for name, tc := range map[string]struct {
		a    aitriagedom.TriageAnalysis
		same bool
	}{
		"complete":     {a: aitriagedom.TriageAnalysis{SeverityAssessment: "medium", SeverityJustification: "j", Summary: "s", RawResponse: good}, same: true},
		"no summary":   {a: aitriagedom.TriageAnalysis{SeverityAssessment: "medium", SeverityJustification: "j", RawResponse: good}},
		"no reason":    {a: aitriagedom.TriageAnalysis{SeverityAssessment: "medium", Summary: "s", RawResponse: good}},
		"a filled one": {a: aitriagedom.TriageAnalysis{SeverityAssessment: "medium", SeverityJustification: "j", Summary: "s", RawResponse: map[string]any{"summary": "s"}}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			h := newEgressHarness(t)
			person := shared.NewID()
			f := h.finding(t, vulnerability.FindingSourceDAST, nil)
			first, err := h.press(f, person, false)
			require.NoError(t, err)
			h.answer(t, first, f)
			row := func(id string) *aitriagedom.TriageResult {
				r, err := h.triage.GetByID(ctx, h.tenantID, shared.MustIDFromString(id))
				require.NoError(t, err)
				return r
			}
			second, err := h.press(f, person, true)
			require.NoError(t, err)
			stored := row(second.JobID)
			stored.SetInput(row(first.JobID).Input())
			require.NoError(t, stored.MarkProcessing())
			require.NoError(t, stored.MarkCompleted(tc.a))

			next, err := h.press(f, person, false)
			require.NoError(t, err)
			require.Equal(t, tc.same, next.Result != nil)
			latest, err := h.svc.GetLatestTriageByFinding(ctx, h.tenantID.String(), f.ID().String(), person)
			require.NoError(t, err)
			if !tc.same {
				latest = latest.LastAnswer
			}
			require.NotNil(t, latest, "what is stored is still shown")
			require.Equal(t, second.JobID, latest.ID)
		})
	}
}

// newModel is the same server with another model.
type newModel struct{ *inTurn }

func (newModel) Model() string { return "newer" }

// R11: the tenth answer of the last 20 that could not be used says that the model
// is the reason; other failures and other models do not count.
func TestAITriage_AModelThatLeavesPartsOutIsNamed(t *testing.T) {
	bad, good := answerWith(t, "summary", nil), validTriageJSON
	h := newEgressHarness(t)
	model := &inTurn{}
	h.svc.llmFactory = fakeFactory{p: model}
	run := func(says string) string {
		t.Helper()
		model.says, model.calls = []string{says}, 0
		f := h.finding(t, vulnerability.FindingSourceDAST, nil)
		row := h.pendingRow(t, f)
		_ = h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID())
		return row.ErrorMessage()
	}
	for i := range 9 {
		require.Equal(t, FailAnswerIncomplete, run(bad), i)
		require.Empty(t, run(good))
	}
	require.Equal(t, FailModelUnfit, run(bad), "the tenth of 19")
	require.Equal(t, FailModelUnfit, run("no JSON"), "ten of 20, this one and nine before it are kept")

	h.svc.llmFactory = fakeFactory{p: newModel{model}}
	require.Equal(t, FailAnswerIncomplete, run(bad), "the count of a new model begins anew")
}
