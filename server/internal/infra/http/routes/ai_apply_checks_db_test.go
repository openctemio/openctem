package routes

// What stops an AI agent also stops the run that is already at the model or on
// a worker, on a real database (docs/architecture/ai-analysis.md, "The built-in
// executor"): nothing is written, the tokens are counted, the run says why.

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aianalysis"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/app/apikey"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// countedTokens is a budget that only counts.
type countedTokens struct{ n int }

func (c *countedTokens) Check(context.Context, shared.ID, tenant.AIPayer, int, bool) error {
	return nil
}
func (c *countedTokens) Record(_ context.Context, _ shared.ID, _ tenant.AIPayer, tokens int) error {
	c.n += tokens
	return nil
}

// useCaseReads is the use case setting, or (err) not readable.
type useCaseReads struct {
	aianalysis.UseCaseSettings
	err error
}

func (u *useCaseReads) UseCaseSetting(ctx context.Context, tenantID shared.ID, uc aidom.UseCase, conn tenant.AIConnection) (aidom.UseCaseSetting, error) {
	if u.err != nil {
		return aidom.UseCaseSetting{}, u.err
	}
	return u.UseCaseSettings.UseCaseSetting(ctx, tenantID, uc, conn)
}

// stoppable is the harness wired as the server does: the AI agents read the AI
// switch too.
func stoppable(t *testing.T) (*aiWorkerHarness, *useCaseReads, *countedTokens) {
	t.Helper()
	h := newAIWorkerHarness(t)
	db := &postgres.DB{DB: h.db}
	repo := postgres.NewAIAnalysisRepository(db)
	scope := datascope.New(postgres.NewDataScopeRepository(db), nil, logger.NewNop())
	scope.SetAdminLookup(func(_ context.Context, _, userID shared.ID) (bool, error) { return userID.String() == h.owner.id, nil })
	h.svc = aianalysis.New(repo, repo,
		apikey.NewHolderPermissions(postgres.NewTenantRepository(db), aiRolePerms{postgres.NewRoleRepository(db)}), scope,
		aianalysis.SettingsConsent{Repo: aiSwitchSettings{off: &h.aiOff, err: &h.aiErr}}, nil, logger.NewNop())
	h.wexec.SetAIAgents(h.svc)
	useCases := &useCaseReads{UseCaseSettings: tenantai.NewService(h.useCases, nil, nil, nil, nil, nil)}
	h.wexec.SetUseCases(useCases)
	tokens := &countedTokens{}
	h.wexec.SetBudget(tokens)
	return h, useCases, tokens
}

func TestAIRun_StoppedWhileItRuns_DB(t *testing.T) {
	h, useCases, tokens := stoppable(t)
	ctx, actx := context.Background(), auditapp.AuditContext{TenantID: h.org, ActorID: h.owner.id}
	worker := h.workerSensor(h.org)
	h.model.reply = `{"suggestions":[` + sgConfirm + `,` + sgSummary + `]}`

	cases := []struct {
		name   string
		during func(t *testing.T, a *aidom.AIAgent)
		status aidom.RunStatus
		code   string
	}{
		{"nothing changes", func(*testing.T, *aidom.AIAgent) {}, aidom.RunCompleted, ""},
		{"the agent is paused", func(t *testing.T, a *aidom.AIAgent) {
			if _, err := h.svc.Pause(ctx, a.ID, true, actx); err != nil {
				t.Error(err)
			}
		}, aidom.RunRefused, aidom.ErrorAIAgentUnavailable},
		{"the agent is disabled", func(t *testing.T, a *aidom.AIAgent) {
			if _, err := h.svc.Disable(ctx, a.ID, actx); err != nil {
				t.Error(err)
			}
		}, aidom.RunRefused, aidom.ErrorAIAgentUnavailable},
		{"the agent is deleted", func(t *testing.T, a *aidom.AIAgent) {
			if err := h.svc.Delete(ctx, a.ID, actx); err != nil {
				t.Error(err)
			}
		}, aidom.RunRefused, aidom.ErrorAIAgentUnavailable},
		{"AI is switched off", func(*testing.T, *aidom.AIAgent) { h.aiOff = true }, aidom.RunRefused, aianalysis.RunErrNotConfigured},
		{"the use case is switched off", func(*testing.T, *aidom.AIAgent) {
			h.setUseCase(h.org, aidom.UseCaseTriage, aidom.UseCaseOff, aidom.DataClassInternal, aidom.DefaultMinConfidence)
		}, aidom.RunRefused, aianalysis.RunErrUseCaseOff},
		{"the AI switch cannot be read", func(*testing.T, *aidom.AIAgent) { h.aiErr = errReadFailed }, aidom.RunFailed, aianalysis.RunErrInternal},
		{"the use case cannot be read", func(*testing.T, *aidom.AIAgent) { useCases.err = errReadFailed }, aidom.RunFailed, aianalysis.RunErrInternal},
	}
	reset := func() {
		h.model.during, h.aiOff, h.aiErr, useCases.err, tokens.n = nil, false, nil, nil, 0
		h.autoApplyTriage()
	}
	check := func(t *testing.T, id shared.ID, f string, status aidom.RunStatus, code string, wantTokens int) {
		t.Helper()
		if status == aidom.RunCompleted {
			if got, _ := h.findingState(f); got != "confirmed" || h.aiComments(f) != 1 {
				t.Errorf("finding %s with %d comments, want confirmed with 1", got, h.aiComments(f))
			}
		} else {
			h.untouched(f)
		}
		run := h.runRow(id)
		if run.Status != status || run.ErrorCode != code || run.CompletedAt == nil {
			t.Errorf("run %s %q, ended %v; want %s %q", run.Status, run.ErrorCode, run.CompletedAt, status, code)
		}
		if run.TokensIn+run.TokensOut != wantTokens || tokens.n != wantTokens {
			t.Errorf("%d tokens on the run, %d in the budget; want %d", run.TokensIn+run.TokensOut, tokens.n, wantTokens)
		}
	}
	for _, c := range cases {
		t.Run(c.name+", while the model answers", func(t *testing.T) {
			reset()
			defer reset()
			a := h.aiAgent("triage")
			f := h.findingFor(a, "medium")
			h.model.during = func() { c.during(t, a) }
			tid, fid := shared.MustIDFromString(h.org), shared.MustIDFromString(f)
			d, err := h.wexec.Analyze(ctx, aianalysis.AnalyzeRequest{TenantID: tid, FindingID: fid, Kind: "triage.v1", AIAgentID: &a.ID, Trigger: aidom.TriggerSchedule})
			if d == nil || (c.code != "") != errors.Is(err, aianalysis.ErrRunRefused) {
				t.Fatalf("%v, %+v", err, d)
			}
			check(t, d.Run.ID, f, c.status, c.code, 120)
		})
		t.Run(c.name+", while a worker answers", func(t *testing.T) {
			reset()
			defer reset()
			a := h.aiAgentOnWorkers("triage")
			f := h.findingFor(a, "medium")
			run := h.askScheduled(a, f)
			h.hold(run, worker)
			c.during(t, a)
			d := h.deliver(run, worker, resultDoc(run.ID.String(), "completed", "["+sgConfirm+","+sgSummary+"]"))
			want := 150
			if c.name == "the agent is deleted" {
				// The run ended with the agent: its late result is not taken.
				want = 0
				if d != nil {
					t.Errorf("a result was taken for a deleted AI agent: %+v", d.Run)
				}
			}
			check(t, run.ID, f, c.status, c.code, want)
		})
	}
}

// The second question takes time too: what stops the run meanwhile stops it
// before the request, and before anything that would follow
// (docs/specs/ai-lowering-second-question.md, R8).
func TestAIRun_StoppedDuringTheSecondQuestion_DB(t *testing.T) {
	h, useCases, tokens := stoppable(t)
	ctx, actx := context.Background(), auditapp.AuditContext{TenantID: h.org, ActorID: h.owner.id}
	mode := func(m aidom.UseCaseMode) {
		h.setUseCase(h.org, aidom.UseCaseTriage, m, aidom.DataClassInternal, aidom.DefaultMinConfidence)
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Error(err)
		}
	}
	const lower = `{"kind":"severity","payload":{"severity":"low","reason":"Test fixture."},"confidence":0.95,"evidence":[{"ref":"bundle:finding.file","quote":"tests/fixtures/tls.conf:3"}]}`

	for _, c := range []struct {
		name     string
		during   func(t *testing.T, a *aidom.AIAgent)
		status   aidom.RunStatus
		code     string
		requests int
		comments int
		reason   string // of the opinion, when no request was filed
	}{
		{"nothing changes", func(*testing.T, *aidom.AIAgent) {}, aidom.RunCompleted, "", 1, 1, ""},
		{"the agent is paused", func(t *testing.T, a *aidom.AIAgent) {
			_, err := h.svc.Pause(ctx, a.ID, true, actx)
			must(t, err)
		}, aidom.RunRefused, aidom.ErrorAIAgentUnavailable, 0, 0, aidom.ErrorAIAgentUnavailable},
		{"the agent is deleted", func(t *testing.T, a *aidom.AIAgent) {
			must(t, h.svc.Delete(ctx, a.ID, actx))
		}, aidom.RunRefused, aidom.ErrorAIAgentUnavailable, 0, 0, aidom.ErrorAIAgentUnavailable},
		{"AI is switched off", func(*testing.T, *aidom.AIAgent) { h.aiOff = true },
			aidom.RunRefused, aianalysis.RunErrNotConfigured, 0, 0, aianalysis.RunErrNotConfigured},
		{"the use case is switched off", func(*testing.T, *aidom.AIAgent) { mode(aidom.UseCaseOff) },
			aidom.RunRefused, aianalysis.RunErrUseCaseOff, 0, 0, aianalysis.RunErrUseCaseOff},
		{"the use case cannot be read", func(*testing.T, *aidom.AIAgent) { useCases.err = errReadFailed },
			aidom.RunFailed, aianalysis.RunErrInternal, 0, 0, aianalysis.RunErrInternal},
		// Not stopped, but it no longer files on its own: both items are comments.
		{"the use case goes back to suggestions", func(*testing.T, *aidom.AIAgent) { mode(aidom.UseCaseSuggest) },
			aidom.RunCompleted, "", 0, 2, "suggest_mode"},
	} {
		for kind, opinion := range map[string]string{"false positive": sgFP, "lower severity": lower} {
			t.Run(c.name+", "+kind, func(t *testing.T) {
				reset := func() {
					h.model.duringSecond, h.aiOff, h.aiErr, useCases.err, tokens.n = nil, false, nil, nil, 0
					h.autoApplyTriage()
				}
				reset()
				defer reset()
				a := h.aiAgent("triage")
				f := h.findingFor(a, "medium")
				asked := 0
				h.model.reply = `{"suggestions":[` + opinion + `,` + sgSummary + `]}`
				h.model.duringSecond = func() { asked++; c.during(t, a) }
				d, err := h.wexec.Analyze(ctx, aianalysis.AnalyzeRequest{TenantID: shared.MustIDFromString(h.org),
					FindingID: shared.MustIDFromString(f), Kind: "triage.v1", AIAgentID: &a.ID, Trigger: aidom.TriggerSchedule})
				if d == nil || len(d.Actions) == 0 || (c.code != "") != errors.Is(err, aianalysis.ErrRunRefused) {
					t.Fatalf("%v, %+v", err, d)
				}
				if asked != 1 {
					t.Fatalf("the second question was asked %d times", asked)
				}
				status, severity, requests := h.findingRow(f)
				if status != "new" || severity != "medium" || requests != c.requests || h.aiComments(f) != c.comments {
					t.Errorf("finding %s %s, %d requests, %d comments; want new medium, %d and %d",
						status, severity, requests, h.aiComments(f), c.requests, c.comments)
				}
				if d.Actions[0].Reason != c.reason {
					t.Errorf("the opinion: %+v, want reason %q", d.Actions[0], c.reason)
				}
				run := h.runRow(d.Run.ID)
				if run.Status != c.status || run.ErrorCode != c.code || run.CompletedAt == nil {
					t.Errorf("run %s %q, ended %v; want %s %q", run.Status, run.ErrorCode, run.CompletedAt, c.status, c.code)
				}
				if run.TokensIn+run.TokensOut != 132 || tokens.n != 132 {
					t.Errorf("%d tokens on the run, %d in the budget; want both questions, 132", run.TokensIn+run.TokensOut, tokens.n)
				}
			})
		}
	}
}

// noCounter is a budget whose counter cannot be read.
type noCounter struct{ countedTokens }

func (*noCounter) Check(_ context.Context, _ shared.ID, _ tenant.AIPayer, _ int, asked bool) error {
	if asked {
		return nil
	}
	return aitriage.ErrBudgetUnavailable
}

// A rule may start a run in a person's name. Without a counter it stops: the
// name is not somebody who waits.
func TestAIRun_CounterAwayStopsARuleInAPersonsName_DB(t *testing.T) {
	h, _, _ := stoppable(t)
	h.wexec.SetBudget(&noCounter{})
	h.model.reply = `{"suggestions":[` + sgSummary + `]}`
	owner := shared.MustIDFromString(h.owner.id)
	a := h.aiAgent("triage")
	for trigger, runs := range map[aidom.Trigger]bool{
		aidom.TriggerOnDemand: true, aidom.TriggerWorkflow: false, aidom.TriggerSchedule: false, aidom.TriggerOnIngest: false,
	} {
		d, err := h.wexec.Analyze(context.Background(), aianalysis.AnalyzeRequest{TenantID: shared.MustIDFromString(h.org),
			FindingID: shared.MustIDFromString(h.findingFor(a, "medium")), Kind: "triage.v1", AIAgentID: &a.ID, TriggeredBy: &owner, Trigger: trigger})
		if d == nil || (err == nil) != runs || !runs && d.Run.ErrorCode != aianalysis.RunErrBudgetUnread {
			t.Errorf("%s: %+v %v", trigger, d, err)
		}
	}
	if _, err := h.wexec.Analyze(context.Background(), aianalysis.AnalyzeRequest{TenantID: shared.MustIDFromString(h.org),
		FindingID: shared.MustIDFromString(h.findingFor(a, "medium")), Kind: "triage.v1", AIAgentID: &a.ID, TriggeredBy: &owner}); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("a run that does not say how it was started: %v", err)
	}
}
