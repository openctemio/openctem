package integration

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"testing"
	"time"

	automationapp "github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/internal/infra/controller"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Automation runs a restart interrupted (they execute in memory): continued
// from the last finished step where that repeats no outside effect, failed
// with a reason otherwise.

type stepCalls struct {
	mu    sync.Mutex
	calls map[string]int
}

func (c *stepCalls) Execute(_ context.Context, in *automationapp.ActionInput) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls[in.RunID.String()+"/"+in.NodeKey]++
	return map[string]any{"ok": true}, nil
}

func (c *stepCalls) of(run shared.ID) (a, b int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[run.String()+"/a"], c.calls[run.String()+"/b"]
}

type allowSteps struct{}

func (allowSteps) AuthorizeStep(ctx context.Context, _ automationapp.StepAuthorization) (context.Context, error) {
	return ctx, nil
}

type restartRig struct {
	t      *testing.T
	db     *sql.DB
	runs   *postgres.AutomationRunRepository
	steps  *postgres.AutomationRunStepRepository
	tenant shared.ID
	wf     *automation.Workflow
	calls  *stepCalls
}

// newRestartRig stores an automation: trigger t, then actions a and b.
func newRestartRig(t *testing.T) *restartRig {
	t.Helper()
	raw := setupTestDB(t)
	t.Cleanup(func() { _ = raw.Close() })
	db := &postgres.DB{DB: raw}
	r := &restartRig{t: t, db: raw, runs: postgres.NewAutomationRunRepository(db), steps: postgres.NewAutomationRunStepRepository(db),
		tenant: createTestTenant(t, raw, "restart-"+shared.NewID().String()), calls: &stepCalls{calls: map[string]int{}}}
	wf, err := automation.NewWorkflow(r.tenant, "restart", "")
	r.must(err)
	r.must(postgres.NewAutomationRepository(db).Create(context.Background(), wf))
	for _, n := range []struct {
		key  string
		kind automation.NodeType
	}{{"t", automation.NodeTypeTrigger}, {"a", automation.NodeTypeAction}, {"b", automation.NodeTypeAction}} {
		node, err := automation.NewNode(wf.ID, n.key, n.kind, n.key)
		r.must(err)
		if n.kind == automation.NodeTypeAction {
			node.Config.ActionType = automation.ActionTypeAssignUser
		}
		r.must(postgres.NewAutomationNodeRepository(db).Create(context.Background(), node))
		wf.AddNode(node)
	}
	for _, e := range [][2]string{{"t", "a"}, {"a", "b"}} {
		edge, err := automation.NewEdge(wf.ID, e[0], e[1])
		r.must(err)
		r.must(postgres.NewAutomationEdgeRepository(db).Create(context.Background(), edge))
	}
	r.wf = wf
	return r
}

func (r *restartRig) must(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *restartRig) exec(q string, args ...any) {
	r.t.Helper()
	_, err := r.db.ExecContext(context.Background(), q, args...)
	r.must(err)
}

// run stores a run as a server that stopped left it: its status, how long
// ago it was made and started, and the status of its steps t, a and b.
func (r *restartRig) run(status string, age time.Duration, t, a, b string) shared.ID {
	r.t.Helper()
	run, err := automation.NewRun(r.wf.ID, r.tenant, automation.TriggerTypeManual, map[string]any{})
	r.must(err)
	run.TotalNodes = 3
	r.must(r.runs.Create(context.Background(), run))
	for i, n := range r.wf.Nodes {
		step, err := automation.NewNodeRun(run.ID, n.ID, n.NodeKey, n.NodeType)
		r.must(err)
		r.must(r.steps.Create(context.Background(), step))
		r.exec(`UPDATE automation_run_steps SET status = $2 WHERE id = $1`, step.ID.String(), []string{t, a, b}[i])
	}
	r.exec(`UPDATE automation_runs SET status = $2::text, created_at = NOW() - $3::interval,
		started_at = CASE WHEN $2::text = 'pending' THEN NULL ELSE NOW() - $3::interval END WHERE id = $1`,
		run.ID.String(), status, age.String())
	return run.ID
}

// server is a restarted server: a new executor and its recovery pass.
func (r *restartRig) server() func() {
	db := &postgres.DB{DB: r.db}
	exec := automationapp.NewWorkflowExecutor(postgres.NewAutomationRepository(db), r.runs, r.steps, logger.NewNop(),
		automationapp.WithExecutorStepAuthorizer(allowSteps{}))
	exec.RegisterActionHandler(automation.ActionTypeAssignUser, r.calls)
	reaper := controller.NewAutomationRunReaper(r.runs, exec, logger.NewNop())
	return func() {
		_, err := reaper.Reconcile(context.Background())
		r.must(err)
	}
}

func (r *restartRig) get(id shared.ID) *automation.Run {
	r.t.Helper()
	run, err := r.runs.GetWithNodeRuns(context.Background(), id)
	r.must(err)
	return run
}

func (r *restartRig) finished(id shared.ID) *automation.Run {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		run := r.get(id)
		if run.Status.IsTerminal() {
			return run
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("run is still %s", run.Status)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *restartRig) wantCalls(name string, id shared.ID, a, b int) {
	r.t.Helper()
	if gotA, gotB := r.calls.of(id); gotA != a || gotB != b {
		r.t.Errorf("%s: step a ran %d times and b %d, want %d and %d", name, gotA, gotB, a, b)
	}
}

func TestAutomationRunsAfterARestart(t *testing.T) {
	r := newRestartRig(t)
	between := r.run("running", 20*time.Minute, "completed", "completed", "pending")
	during := r.run("running", 20*time.Minute, "completed", "running", "pending")
	waiting := r.run("pending", 5*time.Minute, "pending", "pending", "pending")
	alive := r.run("running", time.Minute, "completed", "running", "pending")
	old := r.run("pending", 25*time.Hour, "pending", "pending", "pending")
	twice := r.run("running", 20*time.Minute, "completed", "completed", "pending")
	r.exec(`UPDATE automation_runs SET context = '{"continued_after_restart": true}' WHERE id = $1`, twice.String())
	paused := r.run("paused", 25*time.Hour, "completed", "completed", "pending")

	// Two servers recover at once: every step still runs once.
	first, second := r.server(), r.server()
	var wg sync.WaitGroup
	wg.Go(first)
	wg.Go(second)
	wg.Wait()

	for name, c := range map[string]struct {
		id   shared.ID
		a, b int
	}{"between two steps": {between, 0, 1}, "never started": {waiting, 1, 1}} {
		run := r.finished(c.id)
		if run.Status != automation.RunStatusCompleted || run.CompletedNodes != 3 {
			t.Errorf("%s: %s, %d steps done (%q), want completed with 3", name, run.Status, run.CompletedNodes, run.ErrorMessage)
		}
		r.wantCalls(name, c.id, c.a, c.b)
	}
	for name, c := range map[string]struct {
		id     shared.ID
		reason string
	}{
		"during an outside step": {during, "may or may not have taken effect"},
		"interrupted twice":      {twice, "interrupted again"},
		"waiting for a day":      {old, "not started"},
	} {
		run := r.finished(c.id)
		if run.Status != automation.RunStatusFailed || !strings.Contains(run.ErrorMessage, c.reason) {
			t.Errorf("%s: %s %q, want failed with %q", name, run.Status, run.ErrorMessage, c.reason)
		}
		for _, step := range run.NodeRuns {
			if !step.Status.IsTerminal() {
				t.Errorf("%s: step %s is left %s", name, step.NodeKey, step.Status)
			}
		}
		r.wantCalls(name, c.id, 0, 0)
	}
	for name, c := range map[string]struct {
		id     shared.ID
		status automation.RunStatus
	}{"started a minute ago": {alive, automation.RunStatusRunning}, "paused": {paused, automation.RunStatusPaused}} {
		if got := r.get(c.id).Status; got != c.status {
			t.Errorf("%s: %s, must stay %s", name, got, c.status)
		}
		r.wantCalls(name, c.id, 0, 0)
	}

	// Only the run's organization can take a waiting run.
	queued := r.run("pending", time.Second, "pending", "pending", "pending")
	if ok, err := r.runs.FailPending(context.Background(), shared.NewID(), queued, "x"); err != nil || ok {
		t.Fatalf("another organization failed the run (%v)", err)
	}
	if ok, err := r.runs.ClaimPending(context.Background(), shared.NewID(), queued, time.Now()); err != nil || ok {
		t.Fatalf("another organization claimed the run (%v)", err)
	}
	if ok, err := r.runs.ClaimPending(context.Background(), r.tenant, queued, time.Now()); err != nil || !ok {
		t.Fatalf("the run was not claimed (%v)", err)
	}
	if ok, err := r.runs.ClaimPending(context.Background(), r.tenant, queued, time.Now()); err != nil || ok {
		t.Fatalf("a claimed run was claimed again (%v)", err)
	}
}
