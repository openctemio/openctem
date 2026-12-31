package aitriage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/internal/config"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// switches are what an administrator can turn off while the model answers.
type switches struct {
	*memQueue
	set                                   aidom.UseCaseSetting
	useCaseErr, changesErr, pauseErr      error
	changesPaused, moduleOff, platformOff bool
	settingsErr, moduleErr, planErr       error
	settings                              *fakeAISettings
}

func (s *switches) UseCaseSetting(context.Context, shared.ID, aidom.UseCase, tenant.AIConnection) (aidom.UseCaseSetting, error) {
	return s.set, s.useCaseErr
}

func (s *switches) AutomaticChangesPaused(context.Context, shared.ID) (bool, error) {
	return s.changesPaused, s.changesErr
}

// organizationModules is the organization's own choice of modules, as stored.
type organizationModules struct {
	module.TenantModuleRepository
	s *switches
}

func (o organizationModules) ListByTenant(context.Context, shared.ID) ([]*moduledom.TenantModuleOverride, error) {
	if o.s.moduleErr != nil {
		return nil, o.s.moduleErr
	}
	return nil, nil
}

// plan is what the organization may use. An organization has no switch of its
// own for this module: it goes off with the plan.
type plan struct{ s *switches }

func (p plan) NotEntitled(context.Context, string) (map[string]*time.Time, error) {
	if p.s.moduleOff {
		return map[string]*time.Time{moduledom.ModuleAITriage: nil}, nil
	}
	return nil, p.s.planErr
}

func (s *switches) PausedSince(ctx context.Context, scopes ...string) (*time.Time, error) {
	if s.pauseErr != nil {
		return nil, s.pauseErr
	}
	return s.memQueue.PausedSince(ctx, scopes...)
}

func (s *switches) Get(ctx context.Context, t shared.ID, d tenant.AISettings) (tenant.AISettings, error) {
	if s.settingsErr != nil {
		return tenant.AISettings{}, s.settingsErr
	}
	return s.settings.Get(ctx, t, d)
}

func (s *switches) Save(ctx context.Context, t shared.ID, a tenant.AISettings, at *time.Time) error {
	return s.settings.Save(ctx, t, a, at)
}

func (s *switches) OrgProviderAllowed(context.Context) bool { return !s.platformOff }

type eventsSeen struct{ completed []map[string]any }

func (e *eventsSeen) DispatchAITriageCompleted(_ context.Context, _, _, _ shared.ID, data map[string]any) {
	e.completed = append(e.completed, data)
}
func (e *eventsSeen) DispatchAITriageFailed(context.Context, shared.ID, shared.ID, shared.ID, string) {
}

// What is turned off while the model answers, the first question or the second,
// counts for its answer: the result is kept as a suggestion, files nothing and
// starts nothing, and its tokens are counted.
func TestAITriage_TurnedOffWhileTheModelAnswers(t *testing.T) {
	away := errors.New("away")
	for name, tc := range map[string]struct {
		during   func(h *egressHarness, s *switches)
		notFiled string
		filed    int
		events   int
		review   bool
		own      bool
	}{
		"nothing": {during: func(*egressHarness, *switches) {}, filed: 1, events: 1},
		"AI for the organization": {during: func(h *egressHarness, _ *switches) {
			h.ai.mu.Lock()
			defer h.ai.mu.Unlock()
			h.ai.s.SetOptIn(false, "admin", time.Now())
		}, notFiled: aitriagedom.NotFiledAIOff},
		"the module":        {during: func(_ *egressHarness, s *switches) { s.moduleOff = true }, notFiled: aitriagedom.NotFiledAIOff},
		"the platform's AI": {during: func(h *egressHarness, _ *switches) { h.svc.platformCfg = config.AITriageConfig{} }, notFiled: aitriagedom.NotFiledAIOff},
		"own providers":     {own: true, during: func(_ *egressHarness, s *switches) { s.platformOff = true }, notFiled: aitriagedom.NotFiledAIOff},
		"the use case":      {during: func(_ *egressHarness, s *switches) { s.set.Mode = aidom.UseCaseOff }, notFiled: aitriagedom.NotFiledAIOff},
		"auto-apply":        {during: func(_ *egressHarness, s *switches) { s.set.Mode = aidom.UseCaseSuggest }, events: 1},
		"confidence raised": {during: func(_ *egressHarness, s *switches) { s.set.MinConfidence = 1 }, events: 1},
		"the AI work, by the organization": {during: func(h *egressHarness, s *switches) {
			_, _ = s.SetPaused(context.Background(), aitriagedom.PauseOrg(h.tenantID), h.tenantID, shared.NewID(), true)
		}, notFiled: aitriagedom.NotFiledPaused},
		"the AI work, for the connection": {during: func(h *egressHarness, s *switches) {
			name, _, _ := h.svc.connectionOf(context.Background(), h.tenantID)
			_, _ = s.SetPaused(context.Background(), name, h.tenantID, shared.NewID(), true)
		}, notFiled: aitriagedom.NotFiledPaused},
		"changes without a person": {during: func(_ *egressHarness, s *switches) { s.changesPaused = true },
			notFiled: aitriagedom.NotFiledPaused, events: 1, review: true},
		"settings not readable": {during: func(_ *egressHarness, s *switches) { s.settingsErr = away }, notFiled: aitriagedom.NotFiledUnread},
		"module not readable":   {during: func(_ *egressHarness, s *switches) { s.moduleErr = away }, notFiled: aitriagedom.NotFiledUnread},
		"plan not readable":     {during: func(_ *egressHarness, s *switches) { s.planErr = away }, notFiled: aitriagedom.NotFiledUnread},
		"use case not readable": {during: func(_ *egressHarness, s *switches) { s.useCaseErr = away }, notFiled: aitriagedom.NotFiledUnread},
		"pause not readable":    {during: func(_ *egressHarness, s *switches) { s.pauseErr = away }, notFiled: aitriagedom.NotFiledUnread},
		"changes not readable": {during: func(_ *egressHarness, s *switches) { s.changesErr = away },
			notFiled: aitriagedom.NotFiledUnread, events: 1, review: true},
	} {
		for _, question := range []string{"first", "second"} {
			t.Run(name+", "+question+" question", func(t *testing.T) {
				h := newEgressHarness(t)
				s := &switches{memQueue: h.queue, set: autoApply(), settings: h.ai}
				h.svc.SetUseCases(s)
				h.svc.SetAISettingsRepository(s)
				modules := module.NewModuleService(nil, logger.NewNop())
				modules.SetTenantModuleRepo(organizationModules{s: s})
				modules.SetEntitlements(plan{s})
				h.svc.SetModuleGuard(modules)
				h.svc.SetOrgProviderPolicy(s)
				if tc.own {
					h.ai.s.Mode = tenant.AIModeBYOK
				}
				h.svc.SetAutonomy(s)
				h.svc.SetQueue(s, func() {})
				h.svc.SetRequesterRights(&rightsNow{may: true})
				budget, events, proposer := &memBudget{limit: 1_000_000, used: map[shared.ID]int64{}}, &eventsSeen{}, &countingProposer{}
				h.svc.SetBudgetService(NewBudgetService(budget, BudgetServiceConfig{Enabled: true}, nil))
				h.svc.SetWorkflowDispatcher(events)
				h.svc.SetFalsePositiveProposer(proposer)
				h.llm.resp = fpTriageAs(vulnerability.SeverityMedium)
				h.llm.second = `{"false_positive":true,"severity":"info"}`
				paid := int64(20)
				if question == "first" {
					h.llm.during = func() { tc.during(h, s) }
				} else {
					h.llm.duringSecond = func() { tc.during(h, s) }
				}
				if question == "second" || tc.filed > 0 {
					paid += 10 // the second question is asked only when a request may be filed
				}
				f, err := vulnerability.NewFinding(h.tenantID, shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityMedium, "msg")
				require.NoError(t, err)
				f.SetLocation("tests/fixtures/app.py", 7, 7, 0, 0) // the evidence of the verdict
				h.findings[f.ID()] = f
				row := h.pendingRow(t, f)

				require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
				require.Equal(t, aitriagedom.TriageStatusCompleted, row.Status())
				require.Equal(t, "s", row.AnalysisSummary(), "the result is not lost")
				counted := budget.used
				if tc.own {
					counted = budget.own // its own key: counted apart from the platform's tokens
				}
				require.Equal(t, paid, counted[h.tenantID], "every answer is paid for")
				require.Equal(t, tc.filed, proposer.n)
				require.Equal(t, tc.notFiled, row.NotFiled())
				require.Len(t, events.completed, tc.events)
				if tc.events > 0 {
					require.Equal(t, tc.review, events.completed[0]["needs_review"])
				}
			})
		}
	}
}

// Without the switch wired nothing is filed.
func TestAITriage_NoAutonomyWiredFilesNothing(t *testing.T) {
	h := newEgressHarness(t)
	h.svc.SetAutonomy(nil)
	h.svc.SetUseCases(fakeUseCases{set: autoApply()})
	proposer := &countingProposer{}
	h.svc.SetFalsePositiveProposer(proposer)
	h.llm.resp = fpTriageAs(vulnerability.SeverityMedium)
	f, err := vulnerability.NewFinding(h.tenantID, shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityMedium, "msg")
	require.NoError(t, err)
	f.SetLocation("tests/fixtures/app.py", 7, 7, 0, 0) // the evidence of the verdict
	h.findings[f.ID()] = f
	row := h.pendingRow(t, f)
	require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
	require.Zero(t, proposer.n)
	require.Equal(t, aitriagedom.NotFiledUnread, row.NotFiled())
}
