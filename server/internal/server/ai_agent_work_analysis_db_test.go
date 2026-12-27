package server

// Work of a connected agent beside the platform's own AI analysis
// (docs/specs/agent-work.md): work whose agent went silent makes room for it,
// other work is named as the cause, and what a run says about the rights of its
// giver is not read by its id either.

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestAIAgentWork_ARunIsNotReadByItsID(t *testing.T) {
	r := newWorkRig(t)
	colleague := r.ready("member")
	for name, lose := range map[string]func(a workAIAgent){
		"no_access":   func(a workAIAgent) { r.onlyRights(a, "findings:read") },
		"person_left": func(a workAIAgent) { r.exec(`DELETE FROM tenant_members WHERE user_id = $1`, a.id.String()) },
	} {
		a := r.ready("member")
		work := r.give1(a, kindCheck, nil, r.finding()).WorkID
		lose(a)
		r.mustSweep()
		r.wantStopped(work, name)
		for who, web := range map[string]string{"a colleague": colleague.web, "the administrator": r.tokenA} {
			if code, out := r.call(web, http.MethodGet, "/api/v1/ai/runs/"+work, nil); code != http.StatusNotFound {
				t.Errorf("%s: %s reads %d %.300s", name, who, code, out)
			}
		}
	}
}

func TestAIAgentWork_BesideThePlatformsAnalysis(t *testing.T) {
	r := newWorkRig(t)
	a := r.ready("member")
	repo := postgres.NewAIAnalysisRepository(&postgres.DB{DB: r.db})
	start := func(use aidom.UseCase, finding string) (string, error) {
		run := &aidom.Run{TenantID: r.tenantA, UseCase: use, Kind: "x.legacy", SubjectType: aidom.SubjectFinding, SubjectID: shared.MustIDFromString(finding),
			Executor: aidom.ExecutorBuiltin, Status: aidom.RunRunning, DataClass: aidom.DataClassInternal, Trigger: aidom.TriggerOnDemand}
		err := repo.CreateRun(context.Background(), run)
		return run.ID.String(), err
	}
	silent := func(work string) {
		r.exec(`UPDATE ai_runs SET created_at = now() - interval '61 minutes' WHERE id = $1`, work)
	}

	for kind, use := range map[string]aidom.UseCase{kindCheck: "triage", kindFixSteps: "remediation"} {
		t.Run(kind, func(t *testing.T) {
			f := r.finding()
			work := r.give1(a, kind, nil, f).WorkID
			if _, err := start(use, f); !errors.Is(err, aidom.ErrAIAgentOnIt) {
				t.Errorf("an agent is on it: %v", err)
			}
			r.wantWaiting(work)
			silent(work)
			r.exec(`UPDATE mcp_connection_work SET last_work_call_at = now() WHERE person_id = $1`, a.id.String())
			if _, err := start(use, f); !errors.Is(err, aidom.ErrAIAgentOnIt) {
				t.Errorf("an agent that asked for work a moment ago: %v", err)
			}
			r.wantWaiting(work)
			r.exec(`UPDATE mcp_connection_work SET last_work_call_at = NULL WHERE person_id = $1`, a.id.String())
			run, err := start(use, f)
			if err != nil {
				t.Fatalf("a silent agent keeps the finding: %v", err)
			}
			r.wantStopped(work, "given_to_other")
			if n := r.count(`SELECT count(*) FROM ai_run_handoffs WHERE run_id = $1 AND replaced_by = $2`, work, run); n != 1 {
				t.Error("the old record does not name the new run")
			}
			r.mustSweep()
			r.wantAudit(work, "given_to_other")
			if _, err := start(use, f); !errors.Is(err, aidom.ErrRunInFlight) {
				t.Errorf("a run of the platform is on it: %v", err)
			}
		})
	}

	t.Run("an independent look does not stand in the way", func(t *testing.T) {
		b, f := r.ready("member"), r.finding()
		first := r.give1(a, kindCheck, nil, f).WorkID
		second := r.give1(b, kindCheck, map[string]any{"independent": true}, f)
		if second.Outcome != outcomeMade {
			t.Fatalf("%+v", second)
		}
		silent(first)
		if _, err := start("triage", f); err != nil {
			t.Error(err)
		}
		r.wantWaiting(second.WorkID)
	})

	t.Run("many at once", func(t *testing.T) {
		b := r.ready("member")
		for range 20 {
			f := r.finding()
			silent(r.give1(a, kindCheck, nil, f).WorkID)
			var wg sync.WaitGroup
			wg.Go(func() { r.giveRaw(b, b.client, kindCheck, nil, f) })
			for range 3 {
				wg.Go(func() {
					if _, err := start("triage", f); err != nil && !errors.Is(err, aidom.ErrRunInFlight) && !errors.Is(err, aidom.ErrAIAgentOnIt) {
						t.Errorf("start: %v", err)
					}
				})
			}
			wg.Wait()
			if n := r.count(`SELECT count(*) FROM ai_runs WHERE subject_id = $1 AND status IN ('queued', 'running')`, f); n != 1 {
				t.Fatalf("%d on one finding, want 1", n)
			}
		}
	})
}
