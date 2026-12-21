package scan

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// batchCommands is a command repository that stores batches only: a
// command created one by one fails the test.
type batchCommands struct {
	command.Repository
	t       *testing.T
	batches []command.Batch
	err     error
}

func (r *batchCommands) CreateBatch(_ context.Context, b command.Batch) error {
	if err := b.Validate(); err != nil {
		return err
	}
	if r.err != nil {
		return r.err
	}
	r.batches = append(r.batches, b)
	return nil
}

func (r *batchCommands) Create(context.Context, *command.Command) error {
	r.t.Error("a trigger's command was created one by one, outside the batch")
	return nil
}

// countingExclusions counts the reads of the tenant's exclusions.
type countingExclusions struct {
	tenantExclusionRepo
	reads map[shared.ID]int
}

func (r *countingExclusions) ListActive(ctx context.Context, tenantID shared.ID) ([]*scopedom.Exclusion, error) {
	if r.reads == nil {
		r.reads = map[shared.ID]int{}
	}
	r.reads[tenantID]++
	return r.tenantExclusionRepo.ListActive(ctx, tenantID)
}

// rangeBatches is n one-range jobs (the same documentation range: only
// the number of jobs matters here).
func rangeBatches(n int) *zonePlan {
	plan := &zonePlan{}
	for range n {
		plan.Batches = append(plan.Batches, zoneBatch{Targets: []string{"198.51.100.0/30"}})
	}
	return plan
}

// A zoned run of 1,000 range jobs is one batch: every command, the step
// run queued on the first, the caller's tenant. The exclusions are read
// once for the trigger, and every job still carries the ones near it.
func TestZoneCommands_OneBatchOneExclusionRead(t *testing.T) {
	tenant := shared.NewID()
	excl := &countingExclusions{tenantExclusionRepo: tenantExclusionRepo{byTenant: map[shared.ID][]*scopedom.Exclusion{tenant: {
		approvedExclusion(t, tenant, scopedom.ExclusionTypeIPAddress, "198.51.100.1"),
	}}}}
	svc := splitGate(excl, nil)
	repo := &batchCommands{t: t}
	svc.commandRepo = repo
	sc := &scan.Scan{ID: shared.NewID(), TenantID: tenant, ScannerName: "naabu", TargetsPerJob: 1}
	run := &scanrun.Run{ID: shared.NewID(), TenantID: tenant, Context: map[string]any{}}
	step := scanrun.NewStepRun(run.ID, shared.NewID(), "scan", 1, 0)

	ctx := WithExclusionMemo(context.Background(), tenant)
	if err := svc.createZoneCommands(ctx, sc, run, step, rangeBatches(1000), false); err != nil {
		t.Fatal(err)
	}
	if len(repo.batches) != 1 {
		t.Fatalf("%d batches, want one for the trigger", len(repo.batches))
	}
	b := repo.batches[0]
	if len(b.Commands) != 1000 || b.TenantID != tenant {
		t.Fatalf("batch: %d commands of tenant %s", len(b.Commands), b.TenantID)
	}
	if b.NewStepRun == nil || b.NewStepRun.Status != scanrun.StepRunStatusQueued || *b.NewStepRun.CommandID != b.Commands[0].ID {
		t.Fatalf("step run not stored queued on the first command: %+v", b.NewStepRun)
	}
	if step.Status != scanrun.StepRunStatusQueued {
		t.Fatalf("in-memory step run %s after a stored batch, want queued", step.Status)
	}
	if got := excl.reads[tenant]; got != 1 {
		t.Fatalf("exclusions read %d times for one trigger, want 1", got)
	}
	var p struct {
		Exclusions []string `json:"exclusions"`
	}
	if err := json.Unmarshal(b.Commands[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Exclusions, []string{"198.51.100.1/32"}) {
		t.Fatalf("first job's exclusions = %v", p.Exclusions)
	}
}

// A batch the store refuses leaves the step run as it was (pending), and
// the error reaches the trigger, which fails the run with it.
func TestZoneCommands_RefusedBatchLeavesStepPending(t *testing.T) {
	tenant := shared.NewID()
	svc := splitGate(&tenantExclusionRepo{}, nil)
	repo := &batchCommands{t: t, err: errors.New("db down")}
	svc.commandRepo = repo
	sc := &scan.Scan{ID: shared.NewID(), TenantID: tenant, ScannerName: "naabu", TargetsPerJob: 1}
	run := &scanrun.Run{ID: shared.NewID(), TenantID: tenant, Context: map[string]any{}}
	step := scanrun.NewStepRun(run.ID, shared.NewID(), "scan", 1, 0)
	if err := svc.createZoneCommands(context.Background(), sc, run, step, rangeBatches(3), false); err == nil {
		t.Fatal("a refused batch must fail the trigger")
	}
	if step.Status != scanrun.StepRunStatusPending || step.CommandID != nil {
		t.Fatalf("step run changed by a refused batch: %s %v", step.Status, step.CommandID)
	}
}

// The memo belongs to one tenant: another tenant's read goes to the
// source and gets that tenant's exclusions. A failed read is not kept.
func TestExclusionMemo_TenantAndErrors(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	excl := &countingExclusions{tenantExclusionRepo: tenantExclusionRepo{byTenant: map[shared.ID][]*scopedom.Exclusion{
		a: {approvedExclusion(t, a, scopedom.ExclusionTypeIPAddress, "198.51.100.1")},
		b: {approvedExclusion(t, b, scopedom.ExclusionTypeIPAddress, "198.51.100.2")},
	}}}
	svc := splitGate(excl, nil)
	ctx := WithExclusionMemo(context.Background(), a)

	got, err := svc.JobExclusions(ctx, b, []string{"198.51.100.0/30"})
	if err != nil || !reflect.DeepEqual(got, []string{"198.51.100.2/32"}) {
		t.Fatalf("tenant B through tenant A's memo: %v %v", got, err)
	}
	for range 3 {
		if _, err := svc.JobExclusions(ctx, b, []string{"198.51.100.0/30"}); err != nil {
			t.Fatal(err)
		}
	}
	if excl.reads[b] != 4 {
		t.Fatalf("tenant B read %d times, want every time (not memoized under A)", excl.reads[b])
	}

	excl.err = errors.New("db down")
	if _, err := svc.JobExclusions(ctx, a, []string{"198.51.100.0/30"}); err == nil {
		t.Fatal("a failed read must refuse (fail closed)")
	}
	excl.err = nil
	got, err = svc.JobExclusions(ctx, a, []string{"198.51.100.0/30"})
	if err != nil || !reflect.DeepEqual(got, []string{"198.51.100.1/32"}) {
		t.Fatalf("after a failed read: %v %v", got, err)
	}
	if _, err := svc.JobExclusions(ctx, a, []string{"198.51.100.0/30"}); err != nil {
		t.Fatal(err)
	}
	if excl.reads[a] != 2 {
		t.Fatalf("tenant A read %d times, want 2 (the failure, then one kept read)", excl.reads[a])
	}
}
