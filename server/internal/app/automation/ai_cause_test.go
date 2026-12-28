package automation

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// aiRule is an automation that starts when an AI run ends.
func aiRule(tenant shared.ID, tt automationdom.TriggerType, does automationdom.ActionType, cfg map[string]any) *automationdom.Workflow {
	wf := newWorkflow(tenant, tt, cfg)
	wf.Nodes = append(wf.Nodes, &automationdom.Node{ID: shared.NewID(), NodeType: automationdom.NodeTypeAction,
		Config: automationdom.NodeConfig{ActionType: does}})
	return wf
}

// docs/specs/automation-ai-step.md R1, R2: which automations start when an AI run
// ends, by who asked for the run.
func TestAITriageEvent_WhoAsked(t *testing.T) {
	tenant := shared.NewID()
	allow := map[string]any{"allow_automation_triggers": true}
	for _, tt := range []automationdom.TriggerType{automationdom.TriggerTypeAITriageCompleted, automationdom.TriggerTypeAITriageFailed} {
		again := aiRule(tenant, tt, automationdom.ActionTypeTriggerAITriage, nil)
		againAllowed := aiRule(tenant, tt, automationdom.ActionTypeTriggerAITriage, allow)
		tags := aiRule(tenant, tt, automationdom.ActionTypeAddTags, nil)
		stranger := aiRule(shared.NewID(), tt, automationdom.ActionTypeAddTags, nil)
		by := func(wf *automationdom.Workflow, depth int) string {
			return causeToStore(WithAutomationCause(context.Background(), AutomationCause{RunID: shared.NewID(), WorkflowID: wf.ID, NodeKey: "ask", ChainDepth: depth}))
		}
		other := &automationdom.Workflow{ID: shared.NewID()}
		for name, tc := range map[string]struct {
			cause string
			want  []*automationdom.Workflow
		}{
			"a person or automatic triage":   {"", []*automationdom.Workflow{again, againAllowed, tags}},
			"itself":                         {by(again, 1), []*automationdom.Workflow{againAllowed, tags}},
			"itself, though others may":      {by(againAllowed, 1), []*automationdom.Workflow{tags}},
			"another automation":             {by(other, 1), []*automationdom.Workflow{againAllowed, tags}},
			"the end of a long chain":        {by(other, MaxChainDepth+1), nil},
			"an automation, not known which": {"{}", nil},
			"something not readable":         {"x", nil},
		} {
			t.Run(string(tt)+"/"+name, func(t *testing.T) {
				rec := &triggerRecorder{}
				d := newTestDispatcher(&fakeWorkflowRepo{byTenant: map[shared.ID][]*automationdom.Workflow{
					tenant: {again, againAllowed, tags}, stranger.TenantID: {stranger}}}, rec)
				if err := d.DispatchAITriageEvent(context.Background(), AITriageEvent{TenantID: tenant, FindingID: shared.NewID(),
					TriageID: shared.NewID(), EventType: tt, Cause: tc.cause}); err != nil {
					t.Fatal(err)
				}
				if len(rec.calls) != len(tc.want) {
					t.Fatalf("%d started, want %d", len(rec.calls), len(tc.want))
				}
				for i, c := range rec.calls {
					if c.WorkflowID != tc.want[i].ID || !c.SubjectCooldown {
						t.Fatalf("started %+v", c)
					}
					if got, ok := automationCauseFromData(c.TriggerData); ok != (tc.cause != "") || (ok && got.ChainDepth != 1) {
						t.Fatalf("the run does not know its cause: %+v", got)
					}
				}
			})
		}
	}
}

// The event of a run takes the cause from the claimed run it belongs to.
func TestAITriageEvent_CauseOfTheRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tenant := shared.NewID()
		done := aiRule(tenant, automationdom.TriggerTypeAITriageCompleted, automationdom.ActionTypeAddTags, nil)
		failed := aiRule(tenant, automationdom.TriggerTypeAITriageFailed, automationdom.ActionTypeAddTags, nil)
		rec := &triggerRecorder{}
		d := newTestDispatcher(&fakeWorkflowRepo{byTenant: map[shared.ID][]*automationdom.Workflow{tenant: {done, failed}}}, rec)
		ends := func(wf *automationdom.Workflow, n int) {
			t.Helper()
			ctx := context.Background()
			if wf != nil {
				ctx = aitriagedom.WithClaim(ctx, aitriagedom.ClaimedRun{Cause: causeToStore(WithAutomationCause(ctx,
					AutomationCause{RunID: shared.NewID(), WorkflowID: wf.ID, ChainDepth: 1}))})
			}
			rec.calls = nil
			d.DispatchAITriageCompleted(ctx, tenant, shared.NewID(), shared.NewID(), map[string]any{})
			synctest.Wait()
			d.DispatchAITriageFailed(ctx, tenant, shared.NewID(), shared.NewID(), "provider_error")
			synctest.Wait()
			if len(rec.calls) != n {
				t.Fatalf("%d started, want %d", len(rec.calls), n)
			}
		}
		ends(nil, 2)
		ends(done, 1)
		ends(failed, 1)
	})
}

// A step the daily limit held did nothing, and says so; the run does not fail.
func TestExecutor_AIStepHeldByTheDailyLimit(t *testing.T) {
	wf := reachGraph(t, "t>ask")
	ask := wf.GetNodeByKey("ask")
	ask.Config = automationdom.NodeConfig{ActionType: automationdom.ActionTypeTriggerAITriage}
	e := NewWorkflowExecutor(nil, nil, nil, logger.NewNop(), WithExecutorStepAuthorizer(allowAllSteps{}))
	e.RegisterActionHandler(automationdom.ActionTypeTriggerAITriage, heldStep{})
	run, _ := automationdom.NewRun(wf.ID, wf.TenantID, automationdom.TriggerTypeFindingCreated, nil)
	run.Mode = automationdom.ModeLive
	execCtx := &ExecutionContext{Run: run, Workflow: wf, PrincipalID: *wf.CreatedBy}
	if _, err := e.executeActionNode(context.Background(), execCtx, ask); err != nil {
		t.Fatal(err)
	}
	trace, ok := execCtx.takeTrace("ask")
	if !ok || trace.Out != 0 || trace.Skipped["held:ai_daily_limit"] != 1 {
		t.Fatalf("trace = %+v %v", trace, ok)
	}
}

type heldStep struct{}

func (heldStep) Execute(context.Context, *ActionInput) (map[string]any, error) {
	return map[string]any{"triggered": false, "held": true, "held_reason": heldAILimit}, nil
}

type adminsTold struct {
	admins []shared.ID
	told   []notificationdom.NotificationParams
}

func (a *adminsTold) ActiveAdminIDs(context.Context, shared.ID) ([]shared.ID, error) {
	return a.admins, nil
}

func (a *adminsTold) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	a.told = append(a.told, p)
	return nil
}

// Every administrator is told when the platform pauses an automation, and only then.
func TestFinalizeRun_TellsTheAdministrators(t *testing.T) {
	for name, tc := range map[string]struct {
		failed int
		on     bool
		told   int
	}{
		"paused now":      {maxConsecutiveFailures, true, 2},
		"fails sometimes": {maxConsecutiveFailures - 1, true, 0},
		"was off already": {maxConsecutiveFailures, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			a := &adminsTold{admins: []shared.ID{shared.NewID(), shared.NewID()}}
			wf := &automationdom.Workflow{ID: shared.NewID(), TenantID: shared.NewID(), Name: "x", IsActive: tc.on}
			e := NewWorkflowExecutor(&pauseWorkflowRepo{stored: wf}, &pauseRunRepo{outcomes: failedN(tc.failed)}, nil, logger.NewNop())
			e.SetAdminNotice(a, a)
			run, _ := automationdom.NewRun(wf.ID, wf.TenantID, automationdom.TriggerTypeFindingCreated, nil)
			e.finalizeRun(context.Background(), &ExecutionContext{Run: run, Workflow: wf}, errors.New("step failed"))
			if len(a.told) != tc.told {
				t.Fatalf("%d told, want %d", len(a.told), tc.told)
			}
			for i, p := range a.told {
				if p.TenantID != wf.TenantID || *p.AudienceID != a.admins[i] || p.Message.Code != "automation.paused_failing" {
					t.Fatalf("notice = %+v", p)
				}
			}
		})
	}
}

// docs/specs/automation-ai-step.md R2: two automations cannot build the circle
// together. A asks, B works with the answer and makes A or itself ask again.
func TestAITriageEvent_TwoRulesCannotAskInACircle(t *testing.T) {
	allow := map[string]any{allowAutomationTriggersKey: true}
	ask, status := automationdom.ActionTypeTriggerAITriage, automationdom.ActionTypeUpdateStatus
	for _, end := range []automationdom.TriggerType{automationdom.TriggerTypeAITriageCompleted, automationdom.TriggerTypeAITriageFailed} {
		for name, tc := range map[string]struct {
			aOn, bOn   automationdom.TriggerType
			bDoes      automationdom.ActionType
			cfg        map[string]any
			runs, asks int // how often anything runs, and asks the AI
		}{
			"B asks again, as they come":     {end, end, ask, nil, 1, 1},
			"B asks again, both allow it":    {end, end, ask, allow, 2, 2},
			"B changes the finding":          {automationdom.TriggerTypeFindingStatusChanged, end, status, nil, 2, 1},
			"B changes it, A allows a chain": {automationdom.TriggerTypeFindingStatusChanged, end, status, allow, 2, 1},
		} {
			t.Run(string(end)+"/"+name, func(t *testing.T) {
				tenant, finding := shared.NewID(), shared.NewID()
				a, b := aiRule(tenant, tc.aOn, ask, tc.cfg), aiRule(tenant, tc.bOn, tc.bDoes, tc.cfg)
				rules := map[shared.ID]*automationdom.Workflow{a.ID: a, b.ID: b}
				rec := &triggerRecorder{}
				d := newTestDispatcher(&fakeWorkflowRepo{byTenant: map[shared.ID][]*automationdom.Workflow{tenant: {a, b}}}, rec)

				// Somebody else's event starts A; then every run causes its event.
				rec.calls = []TriggerWorkflowInput{{TenantID: tenant, WorkflowID: a.ID, TriggerType: tc.aOn}}
				runs, asks := 0, 0
				for ; runs < len(rec.calls) && runs < 20; runs++ {
					in := rec.calls[runs]
					run, err := automationdom.NewRun(in.WorkflowID, tenant, in.TriggerType, in.TriggerData)
					if err != nil {
						t.Fatal(err)
					}
					cause := stepCause(run, "step")
					if rules[in.WorkflowID].AsksAI() {
						asks++
						err = d.DispatchAITriageEvent(context.Background(), AITriageEvent{TenantID: tenant, FindingID: finding, TriageID: shared.NewID(),
							EventType: end, Cause: causeToStore(WithAutomationCause(context.Background(), cause))})
					} else {
						for _, wf := range []*automationdom.Workflow{a, b} {
							cfg, ok := triggerConfigFor(wf, automationdom.TriggerTypeFindingStatusChanged)
							if ok && loopBlocked(wf, &cause, cfg) == "" {
								rec.calls = append(rec.calls, TriggerWorkflowInput{TenantID: tenant, WorkflowID: wf.ID,
									TriggerType: automationdom.TriggerTypeFindingStatusChanged, TriggerData: withCause(nil, &cause)})
							}
						}
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				if runs != tc.runs || asks != tc.asks {
					t.Fatalf("%d runs and %d questions, want %d and %d", runs, asks, tc.runs, tc.asks)
				}
			})
		}
	}
}

// The earlier automations survive the way through the queue and a run's trigger data.
func TestAutomationCause_KeepsTheChain(t *testing.T) {
	first, second := shared.NewID(), shared.NewID()
	c := AutomationCause{RunID: shared.NewID(), WorkflowID: second, ChainDepth: 2, Earlier: []shared.ID{first}}
	got, ok := storedCause(causeToStore(WithAutomationCause(context.Background(), c)))
	if !ok || !got.inChain(first) || !got.inChain(second) || got.inChain(shared.NewID()) {
		t.Fatalf("stored cause = %+v %v", got, ok)
	}
	run, _ := automationdom.NewRun(shared.NewID(), shared.NewID(), automationdom.TriggerTypeAITriageCompleted, withCause(nil, got))
	next := stepCause(run, "n")
	if next.ChainDepth != 3 || !next.inChain(first) || !next.inChain(second) || !next.inChain(run.WorkflowID) {
		t.Fatalf("next cause = %+v", next)
	}
}

// standingRepo remembers the mark of a refused owner.
type standingRepo struct {
	pauseWorkflowRepo
	marked bool
}

func (r *standingRepo) MarkOwnerRefused(context.Context, shared.ID, shared.ID) (bool, error) {
	first := !r.marked
	r.marked = true
	now := time.Now()
	r.stored.OwnerRefusedAt = &now
	return first, nil
}

func (r *standingRepo) ClearOwnerRefused(context.Context, shared.ID, shared.ID) error {
	r.marked, r.stored.OwnerRefusedAt = false, nil
	return nil
}

// lacksAI is an authorizer for an owner without the right to ask the AI.
type lacksAI struct{ given bool }

func (a *lacksAI) AuthorizeStep(ctx context.Context, req StepAuthorization) (context.Context, error) {
	if !a.given && req.Permission == permission.AITriageTrigger {
		return ctx, errNotAuthorized(&StandingError{Reason: StandingLacksPermission, Permission: req.Permission}, "no")
	}
	return ctx, nil
}

// R5: the administrators hear of an owner who may not run a step at the first refused
// run, once; again only after it was repaired in between.
func TestFinalizeRun_TellsOfTheFirstRefusal(t *testing.T) {
	graph := reachGraph(t, "t>ask")
	graph.Name = "x"
	graph.GetNodeByKey("ask").Config = automationdom.NodeConfig{ActionType: automationdom.ActionTypeTriggerAITriage}
	repo := &standingRepo{pauseWorkflowRepo: pauseWorkflowRepo{stored: graph}}
	auth, admins := &lacksAI{}, &adminsTold{admins: []shared.ID{shared.NewID()}}
	e := NewWorkflowExecutor(repo, &pauseRunRepo{}, nil, logger.NewNop(), WithExecutorStepAuthorizer(auth))
	e.RegisterActionHandler(automationdom.ActionTypeTriggerAITriage, heldStep{})
	e.SetAdminNotice(admins, admins)
	run := func(tt automationdom.TriggerType, mode automationdom.Mode, reached bool) {
		t.Helper()
		r, _ := automationdom.NewRun(graph.ID, graph.TenantID, tt, nil)
		r.Mode = mode
		ec := &ExecutionContext{Run: r, Workflow: graph, PrincipalID: *graph.CreatedBy, Context: map[string]any{}}
		var err error
		if reached {
			_, err = e.executeActionNode(context.Background(), ec, graph.GetNodeByKey("ask"))
			if err != nil && !IsRunNotAuthorized(err) {
				t.Fatal(err)
			}
		}
		e.finalizeRun(context.Background(), ec, err)
	}
	event, live := automationdom.TriggerTypeFindingCreated, automationdom.ModeLive
	for _, s := range []struct {
		name    string
		tt      automationdom.TriggerType
		mode    automationdom.Mode
		reached bool
		given   bool
		told    int
	}{
		{"a simulated run", event, automationdom.ModeSimulate, true, false, 0},
		{"a run by hand", automationdom.TriggerTypeManual, live, true, false, 0},
		{"the first refusal", event, live, true, false, 1},
		{"the second", event, live, true, false, 1},
		{"a run that did not reach the step", event, live, false, false, 1},
		{"refused again after that", event, live, true, false, 1},
		{"repaired", event, live, true, true, 1},
		{"lost again", event, live, true, false, 2},
	} {
		auth.given = s.given
		run(s.tt, s.mode, s.reached)
		if len(admins.told) != s.told {
			t.Fatalf("%s: %d notices, want %d", s.name, len(admins.told), s.told)
		}
	}
	if m := admins.told[0].Message; m.Code != "automation.owner_lacks_permission" {
		t.Fatalf("notice = %+v", m)
	}
}
