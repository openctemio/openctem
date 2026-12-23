package automation

import (
	"context"
	"strings"
	"testing"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type allowAllSteps struct{}

func (allowAllSteps) AuthorizeStep(ctx context.Context, _ StepAuthorization) (context.Context, error) {
	return ctx, nil
}

type countingAction struct{ calls int }

func (c *countingAction) Execute(context.Context, *ActionInput) (map[string]any, error) {
	c.calls++
	return map[string]any{}, nil
}

type countingNotifier struct{ calls int }

func (c *countingNotifier) Send(context.Context, *NotificationInput) (map[string]any, error) {
	c.calls++
	return map[string]any{}, nil
}

// Only a live run reaches an action or notification handler: a simulate run,
// and a run whose mode is empty or unknown, only records what it would do.
func TestExecutor_OnlyLiveRunsCallHandlers(t *testing.T) {
	for _, mode := range []automationdom.Mode{automationdom.ModeSimulate, "", "LIVE", "dry"} {
		act, notify := &countingAction{}, &countingNotifier{}
		e := NewWorkflowExecutor(nil, nil, nil, logger.NewNop(), WithExecutorStepAuthorizer(allowAllSteps{}))
		e.RegisterActionHandler(automationdom.ActionTypeAddTags, act)
		e.notificationHandler = notify
		run := &automationdom.Run{ID: shared.NewID(), TenantID: shared.NewID(), Mode: mode}
		execCtx := &ExecutionContext{Run: run, Workflow: &automationdom.Workflow{ID: shared.NewID()}, Context: map[string]any{}}
		actNode := &automationdom.Node{NodeKey: "a", NodeType: automationdom.NodeTypeAction,
			Config: automationdom.NodeConfig{ActionType: automationdom.ActionTypeAddTags, ActionConfig: map[string]any{"tags": []any{"x"}}}}
		notifyNode := &automationdom.Node{NodeKey: "n", NodeType: automationdom.NodeTypeNotification,
			Config: automationdom.NodeConfig{NotificationType: automationdom.NotificationTypeSlack}}
		if _, err := e.executeActionNode(context.Background(), execCtx, actNode); err != nil {
			t.Fatalf("mode %q: action step: %v", mode, err)
		}
		if _, err := e.executeNotificationNode(context.Background(), execCtx, notifyNode); err != nil {
			t.Fatalf("mode %q: notification step: %v", mode, err)
		}
		if act.calls != 0 || notify.calls != 0 {
			t.Fatalf("mode %q: handlers called (action %d, notification %d); only a live run may act", mode, act.calls, notify.calls)
		}
	}
}

type modeRunRepo struct {
	automationdom.RunRepository
	run     *automationdom.Run
	started bool
}

func (r *modeRunRepo) GetWithNodeRuns(context.Context, shared.ID) (*automationdom.Run, error) {
	return r.run, nil
}

func (r *modeRunRepo) Update(context.Context, *automationdom.Run) error {
	r.started = true
	return nil
}

type modeWorkflowRepo struct {
	automationdom.WorkflowRepository
	wf *automationdom.Workflow
}

func (r *modeWorkflowRepo) GetWithGraph(context.Context, shared.ID) (*automationdom.Workflow, error) {
	return r.wf, nil
}

type noVersions struct {
	automationdom.VersionRepository
}

// A live run that pins no version would act on the unpublished draft: it is
// refused before it starts.
func TestExecutor_RefusesALiveRunWithoutAPinnedVersion(t *testing.T) {
	tenant := shared.NewID()
	wf := &automationdom.Workflow{ID: shared.NewID(), TenantID: tenant}
	run := &automationdom.Run{ID: shared.NewID(), TenantID: tenant, WorkflowID: wf.ID,
		Status: automationdom.RunStatusPending, Mode: automationdom.ModeLive}
	runs := &modeRunRepo{run: run}
	e := NewWorkflowExecutor(&modeWorkflowRepo{wf: wf}, runs, nil, logger.NewNop(), WithExecutorVersions(noVersions{}))
	err := e.ExecuteWithTenant(context.Background(), run.ID, tenant)
	if err == nil || !strings.Contains(err.Error(), "no pinned version") {
		t.Fatalf("err = %v, want a refusal for a live run without a version", err)
	}
	if runs.started {
		t.Fatal("the run was started")
	}
}

type fixedAction map[string]any

func (a fixedAction) Execute(context.Context, *ActionInput) (map[string]any, error) { return a, nil }

type recordedDeliveries struct {
	automationdom.DeliveryRepository
	rows []*automationdom.Delivery
}

func (r *recordedDeliveries) Record(_ context.Context, d *automationdom.Delivery) error {
	r.rows = append(r.rows, d)
	return nil
}

// A ticket step that filed nothing says so: its trace leaves the finding
// alone with the reason and its delivery is held, not sent.
func TestExecutor_HeldTicketStepIsNotASuccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		out    fixedAction
		skip   string
		status automationdom.DeliveryStatus
	}{
		{"github below the policy", fixedAction{"provider": "github", "held": true, "held_reason": "below_threshold"}, "held:below_threshold", automationdom.DeliveryHeld},
		{"github at the daily limit", fixedAction{"provider": "github", "held": true, "held_reason": "daily_cap"}, "held:daily_cap", automationdom.DeliveryHeld},
		{"finding waiting for verification", fixedAction{"skipped": true, "reason": "finding_held"}, "held:finding_held", automationdom.DeliveryHeld},
		{"filed", fixedAction{"provider": "github", "ticket_key": "#7", "created": true}, "", automationdom.DeliverySent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordedDeliveries{}
			e := NewWorkflowExecutor(nil, nil, nil, logger.NewNop(), WithExecutorStepAuthorizer(allowAllSteps{}))
			e.deliveries = rec
			e.RegisterActionHandler(automationdom.ActionTypeCreateTicket, tc.out)
			ec := &ExecutionContext{Run: &automationdom.Run{ID: shared.NewID(), TenantID: shared.NewID(), Mode: automationdom.ModeLive},
				Workflow: &automationdom.Workflow{ID: shared.NewID()}, Context: map[string]any{}}
			node := &automationdom.Node{NodeKey: "a", NodeType: automationdom.NodeTypeAction,
				Config: automationdom.NodeConfig{ActionType: automationdom.ActionTypeCreateTicket}}
			if _, err := e.executeActionNode(context.Background(), ec, node); err != nil {
				t.Fatal(err)
			}
			if len(rec.rows) != 1 || rec.rows[0].Status != tc.status {
				t.Fatalf("deliveries = %+v, want one %s", rec.rows, tc.status)
			}
			trace, ok := ec.takeTrace("a")
			if tc.skip == "" {
				if ok {
					t.Fatalf("trace = %+v, want the default one", trace)
				}
				return
			}
			if !ok || trace.In != 1 || trace.Out != 0 || trace.Skipped[tc.skip] != 1 {
				t.Fatalf("trace = %+v, want the finding held for %s", trace, tc.skip)
			}
		})
	}
}
