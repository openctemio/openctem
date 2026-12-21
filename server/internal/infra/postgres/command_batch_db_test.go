package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The commands of one trigger are stored in one transaction
// (command_batch.go): all of them with their step run, or nothing. These
// tests drive the real repository against Postgres. Requires DATABASE_URL.

type batchFixture struct {
	ctx   context.Context
	sqlDB *sql.DB
	cmds  *CommandRepository
	runs  *ScanRunRepository
	steps *StepRunRepository
	wakes *countingNotifier
}

type countingNotifier struct {
	mu    sync.Mutex
	wakes []string
}

func (n *countingNotifier) Wake(tenantID, sensorID string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.wakes = append(n.wakes, tenantID+"/"+sensorID)
}
func (n *countingNotifier) WakeAll() {}
func (n *countingNotifier) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.wakes)
}

func newBatchFixture(t *testing.T) *batchFixture {
	t.Helper()
	sqlDB := openSensorDB(t)
	db := &DB{DB: sqlDB}
	f := &batchFixture{
		ctx: context.Background(), sqlDB: sqlDB,
		cmds: NewCommandRepository(db), runs: NewScanRunRepository(db), steps: NewStepRunRepository(db),
		wakes: &countingNotifier{},
	}
	f.cmds.SetChangeNotifier(f.wakes)
	return f
}

// run creates a started run of tenant and returns it.
func (f *batchFixture) run(t *testing.T, tenant shared.ID) *scanrun.Run {
	t.Helper()
	wf := shared.NewID()
	if _, err := f.sqlDB.ExecContext(f.ctx, `INSERT INTO scan_workflows (id, tenant_id, name) VALUES ($1, $2, $3)`,
		wf.String(), tenant.String(), "batch "+wf.String()); err != nil {
		t.Fatal(err)
	}
	run, err := scanrun.NewRun(wf, tenant, nil, scanworkflow.TriggerTypeManual, "", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	run.Start()
	if err := f.runs.Create(f.ctx, run); err != nil {
		t.Fatal(err)
	}
	return run
}

// batchJobs builds n nuclei commands of tenant reporting to step.
func batchJobs(t *testing.T, tenant shared.ID, step *scanrun.StepRun, n int) []*command.Command {
	t.Helper()
	return batchToolJobs(t, "nuclei", tenant, step, n)
}

func batchToolJobs(t *testing.T, tool string, tenant shared.ID, step *scanrun.StepRun, n int) []*command.Command {
	t.Helper()
	out := make([]*command.Command, 0, n)
	for range n {
		raw, _ := json.Marshal(map[string]any{"scanner": tool, "target": uniqueTestHost()})
		c, err := command.NewCommand(tenant, command.CommandTypeScan, command.CommandPriorityNormal, raw)
		if err != nil {
			t.Fatal(err)
		}
		if step != nil {
			c.SetStepRunID(step.ID)
		}
		out = append(out, c)
	}
	return out
}

func (f *batchFixture) countCommands(t *testing.T, where string, args ...any) int {
	t.Helper()
	var n int
	if err := f.sqlDB.QueryRowContext(f.ctx, `SELECT count(*) FROM commands WHERE `+where, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *batchFixture) stepStatus(t *testing.T, id shared.ID) (status string, commandID sql.NullString, found bool) {
	t.Helper()
	err := f.sqlDB.QueryRowContext(f.ctx, `SELECT status, command_id::text FROM scan_run_steps WHERE id = $1`, id.String()).
		Scan(&status, &commandID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", commandID, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return status, commandID, true
}

func queuedOn(sr *scanrun.StepRun, first *command.Command) *scanrun.StepRun {
	q := *sr
	q.CommandID = &first.ID
	q.Queue()
	return &q
}

// A single scan's 1,200 jobs (three INSERTs) and its step run are stored
// together; the step is queued on the first job, every row carries the
// caller's tenant, and the tenant's sensors are woken once, after commit.
func TestCreateBatch_StoresEveryJobAndTheStep(t *testing.T) {
	f := newBatchFixture(t)
	tenant := seedTestTenant(f.ctx, t, f.sqlDB)
	run := f.run(t, tenant)
	step := scanrun.NewStepRun(run.ID, shared.ID{}, "scan", 1, 0)
	jobs := batchJobs(t, tenant, step, 1200)

	if err := f.cmds.CreateBatch(f.ctx, command.Batch{TenantID: tenant, Commands: jobs, NewStepRun: queuedOn(step, jobs[0])}); err != nil {
		t.Fatal(err)
	}
	if n := f.countCommands(t, `scan_run_step_id = $1 AND tenant_id = $2 AND status = 'pending'`, step.ID.String(), tenant.String()); n != 1200 {
		t.Fatalf("stored %d commands of the tenant, want 1200", n)
	}
	if n := f.countCommands(t, `scan_run_step_id = $1 AND tenant_id <> $2`, step.ID.String(), tenant.String()); n != 0 {
		t.Fatalf("%d commands carry another tenant", n)
	}
	status, cmdID, found := f.stepStatus(t, step.ID)
	if !found || status != string(scanrun.StepRunStatusQueued) || cmdID.String != jobs[0].ID.String() {
		t.Fatalf("step run: found=%v status=%q command=%q, want queued on %s", found, status, cmdID.String, jobs[0].ID)
	}
	if got := f.wakes.count(); got != 1 {
		t.Fatalf("woke %d times, want once for the tenant", got)
	}
}

// A failure in the middle (the 701st job, in the second INSERT, collides
// with a stored command) leaves no job and no step run: before, the first
// 700 stayed and were canceled one by one. The run is then failed with the
// reason by the trigger, as before.
func TestCreateBatch_FailureInTheMiddleLeavesNothing(t *testing.T) {
	f := newBatchFixture(t)
	tenant := seedTestTenant(f.ctx, t, f.sqlDB)
	run := f.run(t, tenant)
	step := scanrun.NewStepRun(run.ID, shared.ID{}, "scan", 1, 0)
	jobs := batchJobs(t, tenant, step, 1000)

	existing := batchJobs(t, tenant, nil, 1)[0]
	if err := f.cmds.Create(f.ctx, existing); err != nil {
		t.Fatal(err)
	}
	jobs[700].ID = existing.ID

	err := f.cmds.CreateBatch(f.ctx, command.Batch{TenantID: tenant, Commands: jobs, NewStepRun: queuedOn(step, jobs[0])})
	if !errors.Is(err, shared.ErrAlreadyExists) {
		t.Fatalf("err = %v, want already exists", err)
	}
	if n := f.countCommands(t, `scan_run_step_id = $1`, step.ID.String()); n != 0 {
		t.Fatalf("%d commands left after a failed batch, want 0", n)
	}
	if _, _, found := f.stepStatus(t, step.ID); found {
		t.Fatal("step run stored by a failed batch")
	}
	if got := f.wakes.count(); got != 1 { // the one Create above
		t.Fatalf("woke %d times; a failed batch must wake nobody", got-1)
	}

	// What the trigger does next (triggerSingleScan): the run ends failed
	// with the reason, holding no job.
	run.Fail("Failed to create command: " + err.Error())
	if err := f.runs.Update(f.ctx, run); err != nil {
		t.Fatal(err)
	}
	got, err := f.runs.GetByTenantAndID(f.ctx, tenant, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != scanrun.RunStatusFailed || !strings.Contains(got.ErrorMessage, "Failed to create command") {
		t.Fatalf("run: %s %q, want failed with the reason", got.Status, got.ErrorMessage)
	}
}

// A workflow step's chunks are stored with its queued state; a step that
// finished meanwhile (canceled run) is not reopened and gets no job.
func TestCreateBatch_QueuedStepRun(t *testing.T) {
	f := newBatchFixture(t)
	tenant := seedTestTenant(f.ctx, t, f.sqlDB)
	run := f.run(t, tenant)

	step := scanrun.NewStepRun(run.ID, shared.ID{}, "ports", 1, 0)
	if err := f.steps.Create(f.ctx, step); err != nil {
		t.Fatal(err)
	}
	jobs := batchJobs(t, tenant, step, 3)
	if err := f.cmds.CreateBatch(f.ctx, command.Batch{TenantID: tenant, Commands: jobs, QueuedStepRun: queuedOn(step, jobs[0])}); err != nil {
		t.Fatal(err)
	}
	if status, cmdID, _ := f.stepStatus(t, step.ID); status != string(scanrun.StepRunStatusQueued) || cmdID.String != jobs[0].ID.String() {
		t.Fatalf("step: %q on %q", status, cmdID.String)
	}

	done := scanrun.NewStepRun(run.ID, shared.ID{}, "web", 2, 0)
	done.Status = scanrun.StepRunStatusCanceled
	if err := f.steps.Create(f.ctx, done); err != nil {
		t.Fatal(err)
	}
	late := batchJobs(t, tenant, done, 2)
	err := f.cmds.CreateBatch(f.ctx, command.Batch{TenantID: tenant, Commands: late, QueuedStepRun: queuedOn(done, late[0])})
	if !errors.Is(err, scanrun.ErrStepRunAlreadyFinished) {
		t.Fatalf("err = %v, want step already finished", err)
	}
	if n := f.countCommands(t, `scan_run_step_id = $1`, done.ID.String()); n != 0 {
		t.Fatalf("%d jobs stored for a finished step", n)
	}
	if status, _, _ := f.stepStatus(t, done.ID); status != string(scanrun.StepRunStatusCanceled) {
		t.Fatalf("finished step reopened: %q", status)
	}
}

// Cross-tenant negatives: the rows carry the caller's tenant only. A batch
// naming another tenant's command, run or step run is refused whole, and
// nothing of either tenant changes.
func TestCreateBatch_CrossTenantRefused(t *testing.T) {
	f := newBatchFixture(t)
	a := seedTestTenant(f.ctx, t, f.sqlDB)
	b := seedTestTenant(f.ctx, t, f.sqlDB)
	runA := f.run(t, a)
	stepA := scanrun.NewStepRun(runA.ID, shared.ID{}, "scan", 1, 0)
	if err := f.steps.Create(f.ctx, stepA); err != nil {
		t.Fatal(err)
	}
	runB := f.run(t, b)
	stepB := scanrun.NewStepRun(runB.ID, shared.ID{}, "scan", 1, 0)

	cases := []struct {
		name string
		b    command.Batch
		want error
	}{
		{"a command of another tenant", command.Batch{TenantID: b,
			Commands: append(batchJobs(t, b, nil, 2), batchJobs(t, a, nil, 1)...)}, command.ErrBatchTenant},
		{"no tenant", command.Batch{Commands: batchJobs(t, b, nil, 1)}, command.ErrBatchTenant},
		{"a new step run on another tenant's run", command.Batch{TenantID: b,
			NewStepRun: scanrun.NewStepRun(runA.ID, shared.ID{}, "scan", 1, 0), Commands: batchJobs(t, b, nil, 2)}, shared.ErrNotFound},
		{"jobs reporting to another tenant's step", command.Batch{TenantID: b,
			Commands: batchJobs(t, b, stepA, 2)}, shared.ErrNotFound},
		{"queueing another tenant's step", command.Batch{TenantID: b,
			Commands: batchJobs(t, b, stepB, 2), NewStepRun: stepB, QueuedStepRun: queuedOn(stepA, batchJobs(t, b, nil, 1)[0])}, shared.ErrNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := f.cmds.CreateBatch(f.ctx, tc.b)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			for _, c := range tc.b.Commands {
				if n := f.countCommands(t, `id = $1`, c.ID.String()); n != 0 {
					t.Fatalf("command %s stored by a refused batch", c.ID)
				}
			}
		})
	}
	if _, _, found := f.stepStatus(t, stepB.ID); found {
		t.Fatal("tenant B's step run stored by a refused batch")
	}
	if status, cmdID, _ := f.stepStatus(t, stepA.ID); status != string(scanrun.StepRunStatusPending) || cmdID.Valid {
		t.Fatalf("tenant A's step changed: %q %q", status, cmdID.String)
	}
	if n := f.countCommands(t, `tenant_id = $1`, a.String()); n != 0 {
		t.Fatalf("tenant A got %d commands from tenant B's batches", n)
	}
	if got := f.wakes.count(); got != 0 {
		t.Fatalf("refused batches woke %d streams", got)
	}
}

// TestCreateBatch_Timing compares storing 1,000 jobs one INSERT each (the
// old path) with one batch, and prints the plan of one 500-row INSERT. It
// runs only with OPENCTEM_MEASURE=1 (numbers for the pull request).
func TestCreateBatch_Timing(t *testing.T) {
	if os.Getenv("OPENCTEM_MEASURE") != "1" {
		t.Skip("set OPENCTEM_MEASURE=1 to measure")
	}
	f := newBatchFixture(t)
	tenant := seedTestTenant(f.ctx, t, f.sqlDB)
	run := f.run(t, tenant)
	const n = 1000

	// nuclei is a web tool: each of its jobs also passes the web scope
	// guard (one query per job on both paths); naabu shows the inserts
	// alone.
	for round := range 6 {
		tool := []string{"naabu", "nuclei"}[round%2]
		step := scanrun.NewStepRun(run.ID, shared.ID{}, fmt.Sprintf("one-%d", round), 1, 0)
		if err := f.steps.Create(f.ctx, step); err != nil {
			t.Fatal(err)
		}
		jobs := batchToolJobs(t, tool, tenant, step, n)
		start := time.Now()
		for _, c := range jobs {
			if err := f.cmds.Create(f.ctx, c); err != nil {
				t.Fatal(err)
			}
		}
		one := time.Since(start)

		step2 := scanrun.NewStepRun(run.ID, shared.ID{}, fmt.Sprintf("batch-%d", round), 1, 0)
		jobs2 := batchToolJobs(t, tool, tenant, step2, n)
		start = time.Now()
		if err := f.cmds.CreateBatch(f.ctx, command.Batch{TenantID: tenant, Commands: jobs2, NewStepRun: queuedOn(step2, jobs2[0])}); err != nil {
			t.Fatal(err)
		}
		batch := time.Since(start)
		t.Logf("round %d %s: %d jobs one by one %s, one batch %s", round, tool, n, one.Round(time.Millisecond), batch.Round(time.Millisecond))
	}

	// The plan of one 500-row INSERT (rolled back).
	step := scanrun.NewStepRun(run.ID, shared.ID{}, "explain", 1, 0)
	if err := f.steps.Create(f.ctx, step); err != nil {
		t.Fatal(err)
	}
	jobs := batchJobs(t, tenant, step, commandBatchRows)
	args := make([]any, 0, len(jobs)*commandInsertColumnCount)
	for _, c := range jobs {
		if err := command.AssignHostKeys(c); err != nil {
			t.Fatal(err)
		}
		args = append(args, commandInsertArgs(c, tenant)...)
	}
	tx, err := f.sqlDB.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(f.ctx, "EXPLAIN (ANALYZE, BUFFERS) "+commandBatchInsertSQL(len(jobs)), args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("EXPLAIN (ANALYZE, BUFFERS) of one %d-row INSERT:\n%s", len(jobs), strings.Join(plan, "\n"))
}

// releasingGuard is recordingGuard that also counts the records it gives
// back (command.CreateReleaser), and refuses the command refuse.
type releasingGuard struct {
	recordingGuard
	refuse   shared.ID
	released []shared.ID
}

func (g *releasingGuard) GuardCreate(ctx context.Context, cmd *command.Command) error {
	if cmd.ID == g.refuse {
		g.seen = append(g.seen, cmd.ID)
		return errors.New("refused")
	}
	return g.recordingGuard.GuardCreate(ctx, cmd)
}

func (g *releasingGuard) ReleaseCreate(_ context.Context, cmd *command.Command) {
	g.released = append(g.released, cmd.ID)
}

// SECURITY: a batch passes the same choke point as Create. Every command
// passes the guard and is stored with the payload the guard completed; one
// refusal stores none of the batch and gives back what the guard recorded
// for the others. Without a guard a web job of a tenant with a path
// exclusion is refused (fail closed).
func TestCreateBatch_RunsTheGuard(t *testing.T) {
	f := newBatchFixture(t)
	tenant := seedTestTenant(f.ctx, t, f.sqlDB)
	g := &releasingGuard{}
	f.cmds.SetCreateGuard(g)

	ok := []*command.Command{newWebTestCommand(t, tenant, "nuclei"), newWebTestCommand(t, tenant, "katana")}
	if err := f.cmds.CreateBatch(f.ctx, command.Batch{TenantID: tenant, Commands: ok}); err != nil {
		t.Fatal(err)
	}
	for _, c := range ok {
		if got, _ := storedPayload(f.ctx, t, &DB{DB: f.sqlDB}, c.ID); !strings.Contains(got, `"deny_paths": ["/admin"]`) {
			t.Fatalf("stored payload %s, want the guard's web scope", got)
		}
	}

	refused := []*command.Command{newWebTestCommand(t, tenant, "nuclei"), newWebTestCommand(t, tenant, "nuclei"), newWebTestCommand(t, tenant, "nuclei")}
	g.refuse = refused[2].ID
	if err := f.cmds.CreateBatch(f.ctx, command.Batch{TenantID: tenant, Commands: refused}); err == nil {
		t.Fatal("a batch with a refused command was stored")
	}
	for _, c := range refused {
		if _, found := storedPayload(f.ctx, t, &DB{DB: f.sqlDB}, c.ID); found {
			t.Fatal("a command of a refused batch is in the table")
		}
	}
	if len(g.released) != 2 || g.released[0] != refused[0].ID || g.released[1] != refused[1].ID {
		t.Fatalf("released %v, want the two accepted commands", g.released)
	}

	ruled := seedTestTenant(f.ctx, t, f.sqlDB)
	if _, err := f.sqlDB.ExecContext(f.ctx,
		`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, path_prefix, reason, status, approved_by, approved_at, created_by)
		 VALUES ($1, 'path', 'app.example.com/admin', '/admin', 'test', 'active', 'approver', NOW(), 'requester')`,
		ruled.String()); err != nil {
		t.Fatal(err)
	}
	unguarded := NewCommandRepository(&DB{DB: f.sqlDB})
	web := newWebTestCommand(t, ruled, "nuclei")
	if err := unguarded.CreateBatch(f.ctx, command.Batch{TenantID: ruled, Commands: []*command.Command{web}}); !errors.Is(err, command.ErrWebScopeUnwired) {
		t.Fatalf("unguarded web job in a batch: err = %v, want ErrWebScopeUnwired", err)
	}
}
