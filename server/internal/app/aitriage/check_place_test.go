package aitriage

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type fakePlatform struct {
	to    string
	saved time.Time
}

func (*fakePlatform) PlatformAI(context.Context) (provider, model, apiKey string, ok bool) {
	return "openai_compatible", "m", "k", true
}

func (p *fakePlatform) Destination(context.Context) (string, error) { return p.to, nil }

func (p *fakePlatform) SavedAt(context.Context) (time.Time, error) { return p.saved, nil }

// SECURITY: organizations with an own connection never share its name, also at
// one address with one key, so nothing that is learned about one counts for the
// other. All on the platform's connection share that one.
func TestPlaceForCheck_WhoSharesAConnection(t *testing.T) {
	now, saved := time.Now(), time.Now().Add(-time.Hour)
	own := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAICompatible, BaseURL: "https://ai.example.com/v1",
		ModelOverride: "m", APIKey: "one", EnabledAt: &now, EnabledBy: "admin", UpdatedAt: &now}
	platform := tenant.AISettings{Mode: tenant.AIModePlatform, EnabledAt: &now, EnabledBy: "admin", UpdatedAt: &now}
	place := func(s tenant.AISettings) (p aicheck.Place) {
		h := newEgressHarness(t) // another organization each time
		h.svc.SetPlatformAISource(&fakePlatform{to: "a", saved: saved})
		h.ai.mu.Lock()
		h.ai.s = s
		h.ai.mu.Unlock()
		p, err := h.svc.PlaceForCheck(t.Context(), h.tenantID)
		require.NoError(t, err)
		require.Empty(t, p.Held)
		return p
	}
	a, b := place(own), place(own)
	require.NotEqual(t, a.Connection, b.Connection)
	require.Equal(t, now, a.SavedAt, "with a new key it is tried at once")
	c, d := place(platform), place(platform)
	require.Equal(t, c.Connection, d.Connection)
	require.NotEqual(t, a.Connection, c.Connection)
	require.Equal(t, saved, c.SavedAt)
}

// A trial counts for the destination it was made with. Each of these leads to
// another one, or to another model there.
func TestPlaceForCheck_AnotherDestinationIsAnotherTrial(t *testing.T) {
	h := newEgressHarness(t)
	now := time.Now()
	own := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAICompatible, BaseURL: "https://ai.example.com/v1",
		ModelOverride: "m", SignIn: "bearer", HeadersEnc: "one", CAPEM: "one", PerMinute: 10, MaxParallel: 2, EnabledAt: &now, EnabledBy: "admin"}
	place := func(s tenant.AISettings) string {
		t.Helper()
		h.ai.mu.Lock()
		h.ai.s = s
		h.ai.mu.Unlock()
		p, err := h.svc.PlaceForCheck(t.Context(), h.tenantID)
		require.NoError(t, err)
		require.Empty(t, p.Held)
		require.NotEmpty(t, p.Fingerprint)
		return p.Fingerprint
	}
	first := place(own)
	for name, change := range map[string]func(*tenant.AISettings){
		"provider":      func(s *tenant.AISettings) { s.Provider = tenant.LLMProviderAnthropicCompatible },
		"address":       func(s *tenant.AISettings) { s.BaseURL = "https://other.example.com/v1" },
		"model":         func(s *tenant.AISettings) { s.ModelOverride = "n" },
		"sign-in":       func(s *tenant.AISettings) { s.SignIn = "none" },
		"extra headers": func(s *tenant.AISettings) { s.HeadersEnc = "two" },
		"authority":     func(s *tenant.AISettings) { s.CAPEM = "two" },
	} {
		s := own
		change(&s)
		require.NotEqual(t, first, place(s), name)
	}
	// Speed is no destination, and another key opens the same one.
	s := own
	s.PerMinute, s.MaxParallel, s.APIKey = 20, 4, "another"
	require.Equal(t, first, place(s))

	platform := &fakePlatform{to: "a"}
	h.svc.SetPlatformAISource(platform)
	s = tenant.AISettings{Mode: tenant.AIModePlatform, EnabledAt: &now, EnabledBy: "admin"}
	first = place(s)
	require.Equal(t, first, place(s))
	platform.to = "b"
	require.NotEqual(t, first, place(s), "the platform's destination")

	set := aidom.DefaultUseCaseSetting()
	set.Ceiling = "restricted"
	h.svc.SetUseCases(fakeUseCases{set: set})
	require.NotEqual(t, place(s), first)
}

// A press asks up to four questions, one after another. None of them is ended
// while the connection still has time for its answer.
func TestMaxClaimTime_HoldsEveryQuestion(t *testing.T) {
	require.GreaterOrEqual(t, aitriagedom.MaxClaimTime, 4*llm.MaxAnswerTime+2*time.Minute)
}

// What a check can still use this month ends where the budget refuses the next
// call, which can be below the limit.
func TestMonth_EndsWhereTheBudgetRefuses(t *testing.T) {
	h := newEgressHarness(t)
	month := func(row *BudgetRow, on bool) *aicheck.Month {
		t.Helper()
		h.svc.SetBudgetService(NewBudgetService(&budgetRepoMock{row: row}, BudgetServiceConfig{Enabled: on}, nopLog()))
		m, err := h.svc.Month(t.Context(), h.tenantID)
		require.NoError(t, err)
		return m
	}
	end := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Equal(t, &aicheck.Month{Left: 400, RenewsAt: end}, month(&BudgetRow{TokenLimit: 1000, TokensUsed: 500, BlockThresholdPct: 90, PeriodEnd: end}, true))
	require.Equal(t, &aicheck.Month{Left: 0, RenewsAt: end}, month(&BudgetRow{TokenLimit: 1000, TokensUsed: 950, BlockThresholdPct: 90, PeriodEnd: end}, true))
	require.Nil(t, month(&BudgetRow{TokensUsed: 950}, true), "no limit")
	require.Nil(t, month(&BudgetRow{TokenLimit: 1000}, false), "budgets are off")
}

// The evidence switch is part of what a trial was made with.
func TestPlaceForCheck_TheEvidenceSwitchIsAnotherTrial(t *testing.T) {
	h := newEgressHarness(t)
	place := func(off bool) string {
		t.Helper()
		h.svc.SetCheckQuestions(nil, fakeEvidence{off: off})
		p, err := h.svc.PlaceForCheck(t.Context(), h.tenantID)
		require.NoError(t, err)
		require.NotEmpty(t, p.Fingerprint)
		return p.Fingerprint
	}
	require.NotEqual(t, place(true), place(false))
	require.Equal(t, place(true), place(true))
	h.svc.SetCheckQuestions(nil, fakeEvidence{err: errors.New("database away")})
	_, err := h.svc.PlaceForCheck(t.Context(), h.tenantID)
	require.Error(t, err, "not known is not off")
}

// A name that does not resolve for a while is a model that does not answer: a
// check waits and goes on by itself. An address that may not be used needs a person.
func TestPlaceForCheck_TheAddressDoesNotResolve(t *testing.T) {
	h := newEgressHarness(t)
	for err, held := range map[error]aicheck.Held{
		llm.ErrUnavailable:           aicheck.HeldAway,
		llm.ErrAddressNotAllowed:     aicheck.HeldNotAllowed,
		llm.ErrProviderNotConfigured: aicheck.HeldNotAllowed,
	} {
		h.svc.llmFactory = fakeFactory{err: fmt.Errorf("factory: %w", err)}
		p, perr := h.svc.PlaceForCheck(t.Context(), h.tenantID)
		require.NoError(t, perr)
		require.Equal(t, held, p.Held, err)
	}
}

// The question of a check, and a press, wait for the name to resolve again.
func TestProcessTriage_TheAddressDoesNotResolve(t *testing.T) {
	r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{}, webEvidence(true))
	r.svc.llmFactory = fakeFactory{err: llm.ErrUnavailable}
	ask := func() error {
		ctx := aitriagedom.WithClaim(t.Context(), aitriagedom.ClaimedRun{Run: r.row.ID(), Tenant: r.tenantID, Finding: r.f.ID(), Claim: 1, Check: true})
		return r.svc.ProcessTriage(aitriagedom.WithRetriesLeft(ctx, true), r.row.ID(), r.tenantID, r.f.ID())
	}
	var waits *aitriagedom.WaitsError
	require.ErrorAs(t, ask(), &waits)
	require.Equal(t, aitriagedom.WaitProviderAway, waits.Reason)
	require.NotEqual(t, aitriagedom.TriageStatusFailed, r.row.Status())

	r.svc.llmFactory = fakeFactory{err: llm.ErrAddressNotAllowed}
	require.False(t, errors.As(ask(), &waits))
	require.Equal(t, aitriagedom.TriageStatusFailed, r.triage.rows[r.row.ID()].Status())
}

// The small question of a check: whether anything answers at the connection. It
// holds no finding data and counts for the budget.
func TestAnswersForCheck(t *testing.T) {
	budget := func(row *BudgetRow) *budgetRepoMock { return &budgetRepoMock{row: row} }
	for name, c := range map[string]struct {
		model *scripted
		row   *BudgetRow
		want  aicheck.Tried
		asked int
	}{
		"it answers":                {&scripted{says: []string{"ok"}}, &BudgetRow{TokenLimit: 1000, BlockThresholdPct: 100}, aicheck.Tried{Answered: true, Known: true}, 1},
		"it answers nonsense":       {&scripted{err: llm.ErrInvalidResponse}, nil, aicheck.Tried{Answered: true, Known: true}, 1},
		"it is away":                {&scripted{err: llm.ErrUnavailable}, nil, aicheck.Tried{Known: true, Away: true}, 1},
		"it refuses everything":     {&scripted{err: llm.ErrAccessDenied}, nil, aicheck.Tried{Known: true, KeyRefused: true}, 1},
		"it refuses the key":        {&scripted{err: llm.ErrAuthFailed}, nil, aicheck.Tried{Known: true, KeyRefused: true}, 1},
		"a sign-in page":            {&scripted{err: llm.ErrNotAnAIAnswer}, nil, aicheck.Tried{Known: true}, 1},
		"too many requests":         {&scripted{err: llm.ErrRateLimited}, nil, aicheck.Tried{}, 1},
		"no place became free":      {&scripted{err: fmt.Errorf("places: %w", &llm.WaitError{})}, nil, aicheck.Tried{}, 1},
		"the budget is used up":     {&scripted{says: []string{"ok"}}, &BudgetRow{TokenLimit: 1000, TokensUsed: 1000, BlockThresholdPct: 100}, aicheck.Tried{}, 0},
		"the small question itself": {&scripted{says: []string{"ok"}}, &BudgetRow{TokenLimit: 1000, TokensUsed: 980, BlockThresholdPct: 100}, aicheck.Tried{}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			r := newQuestionRig(t, vulnerability.SeverityLow, c.model, webEvidence(true))
			repo := budget(c.row)
			r.svc.SetBudgetService(NewBudgetService(repo, BudgetServiceConfig{Enabled: true}, nopLog()))
			got, err := r.svc.AnswersForCheck(t.Context(), r.tenantID)
			require.NoError(t, err)
			require.Equal(t, c.want, got)
			require.Len(t, c.model.got, c.asked)
			for _, q := range c.model.got {
				require.NotContains(t, q.SystemPrompt+q.UserPrompt, "Backup file")
			}
			if len(c.model.says) > 0 && c.asked > 0 {
				require.Equal(t, int64(40), repo.incrementDelta, "its tokens count")
			}
		})
	}
	r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{}, webEvidence(true))
	r.svc.SetBudgetService(NewBudgetService(&budgetRepoMock{getErr: errors.New("database away")}, BudgetServiceConfig{Enabled: true}, nopLog()))
	got, _ := r.svc.AnswersForCheck(t.Context(), r.tenantID)
	require.Zero(t, got)
	require.Empty(t, r.model.got, "a budget that cannot be read asks nothing")
}

// The small question gets the time of a question about a finding, or a slow model
// would never be seen to answer. A model that has to be loaded first is asked once
// more at once, while it is loaded.
func TestAnswersForCheck_TheModelIsSlow(t *testing.T) {
	answered, away := aicheck.Tried{Answered: true, Known: true}, aicheck.Tried{Away: true, Known: true}
	for name, c := range map[string]struct {
		model slowModel
		want  aicheck.Tried
		asked int
		took  time.Duration
	}{
		"20 seconds for each answer":   {slowModel{takes: []time.Duration{20 * time.Second}}, answered, 1, 20 * time.Second},
		"150 seconds, then quick":      {slowModel{takes: []time.Duration{150 * time.Second, time.Second}}, answered, 2, 121 * time.Second},
		"it never answers":             {slowModel{takes: []time.Duration{time.Hour}}, away, 2, 4 * time.Minute},
		"the call ends itself, always": {slowModel{takes: []time.Duration{0}, err: llm.ErrTimeout}, away, 2, 0},
		"it is down":                   {slowModel{takes: []time.Duration{0}, err: llm.ErrUnavailable}, away, 1, 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{}, webEvidence(true))
				r.svc.llmFactory = fakeFactory{p: &c.model}
				began := time.Now()
				got, err := r.svc.AnswersForCheck(t.Context(), r.tenantID)
				require.NoError(t, err)
				require.Equal(t, c.want, got)
				require.Equal(t, c.asked, c.model.asked)
				require.Equal(t, c.took, time.Since(began))
				place, err := r.svc.PlaceForCheck(t.Context(), r.tenantID)
				require.NoError(t, err)
				require.Greater(t, place.AskTime, time.Since(began), "nobody else asks meanwhile")
			})
		})
	}
	// The server stops meanwhile: nothing is known.
	ctx, stop := context.WithCancel(t.Context())
	stop()
	r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{}, webEvidence(true))
	r.svc.llmFactory = fakeFactory{p: &slowModel{takes: []time.Duration{time.Hour}}}
	got, err := r.svc.AnswersForCheck(ctx, r.tenantID)
	require.Error(t, err)
	require.Zero(t, got)
}

// slowModel takes its time for each answer in turn, the last one for all later ones.
type slowModel struct {
	takes []time.Duration
	err   error
	asked int
}

func (*slowModel) Name() string    { return "small" }
func (*slowModel) Model() string   { return "small-1" }
func (*slowModel) Validate() error { return nil }
func (m *slowModel) Complete(ctx context.Context, _ llm.CompletionRequest) (*llm.CompletionResponse, error) {
	m.asked++
	select {
	case <-ctx.Done():
		return nil, llm.ErrContextCanceled
	case <-time.After(m.takes[min(m.asked, len(m.takes))-1]):
	}
	if m.err != nil {
		return nil, m.err
	}
	return &llm.CompletionResponse{Content: "ok"}, nil
}
