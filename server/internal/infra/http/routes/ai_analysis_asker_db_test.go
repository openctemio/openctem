package routes

// An analysis a person asked for runs with that person's rights and the AI
// agent's own, whichever are smaller, on a real database
// (docs/architecture/ai-analysis.md, "A run a person asked for"). The agent of
// these tests is owned by the organization's owner, who holds everything.

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/aianalysis"
	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// askerNotAllowed is the error code of a run whose person lost the right to it.
const askerNotAllowed = "requester_not_allowed"

var (
	askerReads    = []permission.Permission{permission.FindingsRead, permission.AITriageTrigger}
	askerComments = append([]permission.Permission{permission.FindingsComment}, askerReads...)
	askerConfirms = append([]permission.Permission{permission.FindingsStatus, permission.FindingsWrite}, askerComments...)
)

// asker is a member with exactly perms.
func (h *aiWorkerHarness) asker(perms ...permission.Permission) policyUser {
	h.t.Helper()
	u := h.member(h.org, "member")
	h.customRoleMember(u, h.org, perms...)
	return u
}

// sharedFinding is a new finding in the agent's scope and in u's.
func (h *aiWorkerHarness) sharedFinding(a *aidom.AIAgent, u policyUser) (finding, asset string) {
	h.t.Helper()
	finding, asset = h.findingFor(a, "medium"), uuid.NewString()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, asset, h.org, "asker-"+asset[:8]+".example")
	h.exec(`UPDATE findings SET asset_id = $2 WHERE id = $1`, finding, asset)
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, u.id, h.org, asset)
	return finding, asset
}

// askAs asks for an analysis as u; e is the executor the agent runs on.
func (h *aiWorkerHarness) askAs(e *aianalysis.BuiltinExecutor, u policyUser, a *aidom.AIAgent, findingID string) (*aianalysis.RunDetail, error) {
	h.t.Helper()
	tid, fid, uid := shared.MustIDFromString(h.org), shared.MustIDFromString(findingID), shared.MustIDFromString(u.id)
	req := aianalysis.AnalyzeRequest{TenantID: tid, FindingID: fid, Kind: "triage.v1", TriggeredBy: &uid, Trigger: aidom.TriggerOnDemand}
	if a != nil {
		req.AIAgentID = &a.ID
	}
	return e.Analyze(context.Background(), req)
}

// untouched fails when the AI agent left anything on the finding.
func (h *aiWorkerHarness) untouched(findingID string) {
	h.t.Helper()
	if status, _ := h.findingState(findingID); status != "new" {
		h.t.Errorf("the finding is %s, want new", status)
	}
	if n := h.aiComments(findingID); n != 0 {
		h.t.Errorf("%d comments on the finding, want none", n)
	}
}

// What the person may do is the limit; the owner of the agent adds nothing.
func TestAIAsker_RightsAreTheLimit_DB(t *testing.T) {
	h := newAIWorkerHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	h.model.reply = `{"suggestions":[` + sgConfirm + `]}`

	t.Run("may not change a status: the verdict stays a comment", func(t *testing.T) {
		u := h.asker(askerComments...)
		f, _ := h.sharedFinding(a, u)
		d, err := h.askAs(h.executor, u, a, f)
		if err != nil {
			t.Fatal(err)
		}
		if got := outcomes(d)["verdict"]; got != aianalysis.ActionCommented {
			t.Errorf("verdict %s, want commented", got)
		}
		if status, _ := h.findingState(f); status != "new" {
			t.Errorf("a person who may not change a status got the finding %s", status)
		}
	})
	t.Run("may not comment: refused before anything is sent", func(t *testing.T) {
		u := h.asker(askerReads...)
		for name, aiAgent := range map[string]*aidom.AIAgent{"named agent": a, "any agent": nil} {
			f, _ := h.sharedFinding(a, u)
			h.model.prompt = ""
			if _, err := h.askAs(h.executor, u, aiAgent, f); !errors.Is(err, shared.ErrForbidden) {
				t.Errorf("%s: %v, want forbidden", name, err)
			}
			if h.model.prompt != "" {
				t.Errorf("%s: the finding was sent to the model", name)
			}
			if n := h.count(`SELECT count(*) FROM ai_runs WHERE subject_id = $1`, f); n != 0 {
				t.Errorf("%s: %d runs recorded", name, n)
			}
			h.untouched(f)
		}
		// Somebody without the right asked: that is no reason to pause the agent.
		if st := h.count(`SELECT count(*) FROM ai_agents WHERE user_id = $1 AND status = 'active'`, a.ID.String()); st != 1 {
			t.Error("a person without the right paused the agent")
		}
	})
	t.Run("may not open the finding", func(t *testing.T) {
		u := h.asker(askerConfirms...)
		f := h.findingFor(a, "medium")
		h.model.prompt = ""
		if _, err := h.askAs(h.executor, u, a, f); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("%v, want not found", err)
		}
		if h.model.prompt != "" {
			t.Error("the finding was sent to the model")
		}
		h.untouched(f)
	})
	// The one rule for who may still act decides about the asker too.
	for name, set := range map[string]string{
		"suspended": `UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1 AND tenant_id = $2`,
		"expired":   `UPDATE tenant_members SET expires_at = now() - interval '1 minute' WHERE user_id = $1 AND tenant_id = $2`,
		"no role":   `DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`,
	} {
		t.Run("may not act: "+name, func(t *testing.T) {
			u := h.asker(askerConfirms...)
			f, _ := h.sharedFinding(a, u)
			h.exec(set, u.id, h.org)
			h.model.prompt = ""
			if _, err := h.askAs(h.executor, u, a, f); !errors.Is(err, aianalysis.ErrAsker) || !errors.Is(err, shared.ErrForbidden) {
				t.Errorf("%v, want ErrAsker, forbidden", err)
			}
			if h.model.prompt != "" {
				t.Error("the finding was sent to the model")
			}
			h.untouched(f)
		})
	}
	t.Run("may do all of it: applied", func(t *testing.T) {
		u := h.asker(askerConfirms...)
		f, _ := h.sharedFinding(a, u)
		d, err := h.askAs(h.executor, u, a, f)
		if err != nil || outcomes(d)["verdict"] != aianalysis.ActionApplied {
			t.Fatalf("%+v, %v", d, err)
		}
	})
	t.Run("the agent is the limit for a person who may do more", func(t *testing.T) {
		suggest := h.aiAgent("suggest")
		f := h.findingFor(suggest, "medium")
		d, err := h.askAs(h.executor, h.owner, suggest, f)
		if err != nil || outcomes(d)["verdict"] != aianalysis.ActionCommented {
			t.Fatalf("%+v, %v", d, err)
		}
		// Outside the agent's own scope, inside the person's.
		if _, err := h.askAs(h.executor, h.owner, a, f); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("a finding outside the agent's scope: %v", err)
		}
	})
	t.Run("nobody asked: the owners, as before", func(t *testing.T) {
		f := h.findingFor(a, "medium")
		d, err := h.analyze(a, f, "triage.v1")
		if err != nil || outcomes(d)["verdict"] != aianalysis.ActionApplied {
			t.Fatalf("%+v, %v", d, err)
		}
	})
}

// askerLosses takes the right to a run away from the person who asked, in
// every way it can go.
func askerLosses(h *aiWorkerHarness) map[string]func(u policyUser, a *aidom.AIAgent, finding, asset string) {
	return map[string]func(policyUser, *aidom.AIAgent, string, string){
		"the finding leaves the data scope": func(u policyUser, _ *aidom.AIAgent, _, asset string) {
			h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, u.id, asset)
		},
		"the right to comment is taken away": func(u policyUser, _ *aidom.AIAgent, _, _ string) {
			h.customRoleMember(u, h.org, askerReads...)
		},
		"the membership is suspended": func(u policyUser, _ *aidom.AIAgent, _, _ string) {
			h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1 AND tenant_id = $2`, u.id, h.org)
		},
		"the membership ran out": func(u policyUser, _ *aidom.AIAgent, _, _ string) {
			h.exec(`UPDATE tenant_members SET expires_at = now() - interval '1 minute' WHERE user_id = $1 AND tenant_id = $2`, u.id, h.org)
		},
		"every role is taken away": func(u policyUser, _ *aidom.AIAgent, _, _ string) {
			h.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, u.id, h.org)
		},
		"the account is deactivated": func(u policyUser, _ *aidom.AIAgent, _, _ string) {
			h.exec(`UPDATE users SET status = 'inactive' WHERE id = $1`, u.id)
		},
		"the member is removed": func(u policyUser, _ *aidom.AIAgent, _, _ string) {
			h.exec(`DELETE FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`, u.id, h.org)
		},
		"the account is deleted": func(u policyUser, _ *aidom.AIAgent, _, _ string) {
			h.exec(`DELETE FROM users WHERE id = $1`, u.id)
		},
		"the finding moves to a campaign without them": func(_ policyUser, _ *aidom.AIAgent, finding, _ string) {
			camp := uuid.NewString()
			h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'asker')`, camp, h.org)
			h.exec(`UPDATE findings SET source = 'pentest', pentest_campaign_id = $2 WHERE id = $1`, finding, camp)
		},
	}
}

// The rights are read again before the answer is applied: what the person
// lost while the model was writing is lost for the run too.
func TestAIAsker_RightsLostWhileTheModelAnswers_DB(t *testing.T) {
	h := newAIWorkerHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	h.model.reply = `{"suggestions":[` + sgConfirm + `,` + sgSummary + `]}`
	for name, lose := range askerLosses(h) {
		t.Run(name, func(t *testing.T) {
			u := h.asker(askerConfirms...)
			f, asset := h.sharedFinding(a, u)
			h.model.during = func() { lose(u, a, f, asset) }
			defer func() { h.model.during = nil }()
			d, err := h.askAs(h.executor, u, a, f)
			if !errors.Is(err, aianalysis.ErrRunRefused) || d == nil || d.Run.Status != aidom.RunRefused || d.Run.ErrorCode != askerNotAllowed {
				t.Errorf("%v, run %+v; want refused %s", err, d, askerNotAllowed)
			} else if d.Run.TokensIn == 0 {
				t.Error("the tokens of the call are not on the run")
			}
			h.untouched(f)
		})
	}
	for name, run := range map[string]func(f string) (*aianalysis.RunDetail, error){
		"a person asked": func(f string) (*aianalysis.RunDetail, error) { return h.askAs(h.executor, h.owner, a, f) },
		"nobody asked":   func(f string) (*aianalysis.RunDetail, error) { return h.analyze(a, f, "triage.v1") },
	} {
		t.Run("the agent is stopped, "+name, func(t *testing.T) {
			h.exec(`UPDATE ai_agents SET status = 'active', pause_reason = NULL WHERE user_id = $1`, a.ID.String())
			f := h.findingFor(a, "medium")
			h.model.during = func() {
				h.exec(`UPDATE ai_agents SET status = 'disabled', pause_reason = 'admin' WHERE user_id = $1`, a.ID.String())
			}
			defer func() { h.model.during = nil }()
			if d, err := run(f); !errors.Is(err, aianalysis.ErrRunRefused) || d.Run.ErrorCode != aidom.ErrorAIAgentUnavailable {
				t.Errorf("%v, %+v", err, d)
			}
			h.untouched(f)
			// The stored run has ended: nothing waits for it or takes it up again.
			if n := h.count(`SELECT count(*) FROM ai_runs WHERE subject_id = $1 AND status = 'refused' AND error_code = $2 AND completed_at IS NOT NULL`,
				f, aidom.ErrorAIAgentUnavailable); n != 1 {
				t.Errorf("%d refused runs stored, want 1", n)
			}
		})
	}
}

// A worker answers minutes later: the same rule when its result is taken.
func TestAIAsker_WorkerResult_DB(t *testing.T) {
	h := newAIWorkerHarness(t)
	h.autoApplyTriage()
	a := h.aiAgentOnWorkers("triage")
	worker := h.workerSensor(h.org)
	ask := func(t *testing.T, u policyUser, f string) *aidom.Run {
		t.Helper()
		d, err := h.askAs(h.wexec, u, a, f)
		if err != nil || d.Run.CommandID == nil {
			t.Fatalf("queue the analysis job: %v", err)
		}
		h.hold(d.Run, worker)
		return d.Run
	}
	doc := func(r *aidom.Run) string {
		return resultDoc(r.ID.String(), "completed", "["+sgConfirm+","+sgSummary+"]")
	}

	t.Run("may not change a status", func(t *testing.T) {
		u := h.asker(askerComments...)
		f, _ := h.sharedFinding(a, u)
		run := ask(t, u, f)
		if got := outcomes(h.deliver(run, worker, doc(run)))["verdict"]; got != aianalysis.ActionCommented {
			t.Errorf("verdict %s, want commented", got)
		}
		if status, _ := h.findingState(f); status != "new" {
			t.Errorf("finding %s, want new", status)
		}
	})
	t.Run("may not comment: no job", func(t *testing.T) {
		u := h.asker(askerReads...)
		f, _ := h.sharedFinding(a, u)
		if _, err := h.askAs(h.wexec, u, a, f); !errors.Is(err, shared.ErrForbidden) {
			t.Errorf("%v, want forbidden", err)
		}
		if n := h.count(`SELECT count(*) FROM commands WHERE type = 'analyze' AND tenant_id = $1 AND payload::text LIKE '%' || $2 || '%'`, h.org, f); n != 0 {
			t.Errorf("%d jobs queued", n)
		}
	})
	for name, lose := range askerLosses(h) {
		t.Run(name, func(t *testing.T) {
			u := h.asker(askerConfirms...)
			f, asset := h.sharedFinding(a, u)
			run := ask(t, u, f)
			lose(u, a, f, asset)
			d := h.deliver(run, worker, doc(run))
			if d == nil || d.Run.Status != aidom.RunRefused || d.Run.ErrorCode != askerNotAllowed {
				t.Errorf("run %+v, want refused %s", d, askerNotAllowed)
			}
			h.untouched(f)
		})
	}
	t.Run("a person who keeps the rights", func(t *testing.T) {
		u := h.asker(askerConfirms...)
		f, _ := h.sharedFinding(a, u)
		run := ask(t, u, f)
		if d := h.deliver(run, worker, doc(run)); d == nil || outcomes(d)["verdict"] != aianalysis.ActionApplied {
			t.Errorf("run %+v, want applied", d)
		}
	})
}

// Suggestions that wait for a person are still the AI agent's comments: who
// may not comment does not get one that way either.
func TestAIAsker_ResultsWaitForAPerson_DB(t *testing.T) {
	h := newAIWorkerHarness(t)
	h.setUseCase(h.org, aidom.UseCaseTriage, aidom.UseCaseSuggest, aidom.DataClassInternal, aidom.DefaultMinConfidence)
	a := h.aiAgent("triage")
	h.model.reply = `{"suggestions":[` + sgConfirm + `]}`
	u := h.asker(askerReads...)
	f, _ := h.sharedFinding(a, u)
	if _, err := h.askAs(h.executor, u, a, f); !errors.Is(err, shared.ErrForbidden) {
		t.Errorf("%v, want forbidden", err)
	}
	h.untouched(f)
}

// unreadable is the database failing while the rights of a person are read;
// what names the read ("" = none).
type unreadable struct {
	aianalysis.FindingScope
	aianalysis.PermissionHolder
	what string
}

var errReadFailed = errors.New("connection reset")

func (u *unreadable) AssertMayAct(ctx context.Context, tenantID, userID shared.ID) error {
	if u.what == "who may act" {
		return errReadFailed
	}
	return u.FindingScope.AssertMayAct(ctx, tenantID, userID)
}

func (u *unreadable) HeldPermissions(ctx context.Context, tenantID, userID shared.ID) (bool, []string, error) {
	if u.what == "permissions" {
		return false, nil, errReadFailed
	}
	return u.PermissionHolder.HeldPermissions(ctx, tenantID, userID)
}

func (u *unreadable) AssertFindingCampaignForUser(ctx context.Context, tenantID, userID, findingID shared.ID) error {
	if u.what == "campaign" {
		return errReadFailed
	}
	return u.FindingScope.AssertFindingCampaignForUser(ctx, tenantID, userID, findingID)
}

// Rights that could not be read are not rights the person lost: nothing is
// written either, and the run says which of the two it was.
func TestAIAsker_RightsThatCannotBeRead_DB(t *testing.T) {
	const notChecked = "rights_not_checked"
	h := newAIWorkerHarness(t)
	h.autoApplyTriage()
	h.model.reply = `{"suggestions":[` + sgConfirm + `,` + sgSummary + `]}`
	db := &postgres.DB{DB: h.db}
	repo := postgres.NewAIAnalysisRepository(db)
	rights := &unreadable{
		FindingScope:     datascope.New(postgres.NewDataScopeRepository(db), nil, logger.NewNop()),
		PermissionHolder: apikey.NewHolderPermissions(postgres.NewTenantRepository(db), aiRolePerms{postgres.NewRoleRepository(db)}),
	}
	svc := aianalysis.New(repo, repo, rights, rights, nil, nil, logger.NewNop())
	h.executor.SetAIAgents(svc)
	h.wexec.SetAIAgents(svc)
	builtin, onWorkers, worker := h.aiAgent("triage"), h.aiAgentOnWorkers("triage"), h.workerSensor(h.org)

	for _, what := range []string{"who may act", "permissions", "campaign"} {
		t.Run(what+", while the model answers", func(t *testing.T) {
			u := h.asker(askerConfirms...)
			f, _ := h.sharedFinding(builtin, u)
			h.model.during = func() { rights.what = what }
			defer func() { h.model.during, rights.what = nil, "" }()
			d, err := h.askAs(h.executor, u, builtin, f)
			if !errors.Is(err, aianalysis.ErrRunRefused) || d == nil || d.Run.Status != aidom.RunRefused || d.Run.ErrorCode != notChecked {
				t.Errorf("%v, run %+v; want refused %s", err, d, notChecked)
			}
			h.untouched(f)
		})
		t.Run(what+", when a worker's result is taken", func(t *testing.T) {
			u := h.asker(askerConfirms...)
			f, _ := h.sharedFinding(onWorkers, u)
			d, err := h.askAs(h.wexec, u, onWorkers, f)
			if err != nil || d.Run.CommandID == nil {
				t.Fatalf("queue the analysis job: %v", err)
			}
			h.hold(d.Run, worker)
			rights.what = what
			defer func() { rights.what = "" }()
			d = h.deliver(d.Run, worker, resultDoc(d.Run.ID.String(), "completed", "["+sgConfirm+","+sgSummary+"]"))
			if d == nil || d.Run.Status != aidom.RunRefused || d.Run.ErrorCode != notChecked {
				t.Errorf("run %+v, want refused %s", d, notChecked)
			}
			h.untouched(f)
		})
		t.Run(what+", at the start", func(t *testing.T) {
			u := h.asker(askerConfirms...)
			f, _ := h.sharedFinding(builtin, u)
			h.model.prompt, rights.what = "", what
			defer func() { rights.what = "" }()
			// Our failure, not a refusal of the person.
			if _, err := h.askAs(h.executor, u, builtin, f); !errors.Is(err, errReadFailed) || errors.Is(err, aianalysis.ErrAsker) || errors.Is(err, shared.ErrForbidden) {
				t.Errorf("%v, want the failed read", err)
			}
			if h.model.prompt != "" {
				t.Error("the finding was sent to the model")
			}
			h.untouched(f)
		})
	}
}
