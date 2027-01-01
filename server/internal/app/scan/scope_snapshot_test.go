package scan

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeSnapshots struct {
	got scopedom.RunTargets
	err error
}

func (f *fakeSnapshots) RecordRunSnapshot(_ context.Context, _, _ shared.ID, run scopedom.RunTargets) (string, error) {
	f.got = run
	return "abc", f.err
}

// A run records the snapshot of its targets; a failed snapshot is a
// warning on the run, never a refusal (RFC-065 §9).
func TestRecordScopeSnapshot(t *testing.T) {
	ctx := context.Background()
	rec := &fakeSnapshots{}
	svc := &Service{scopeSnapshots: rec, logger: logger.NewNop()}
	run := &scanrun.Run{ID: shared.NewID(), TenantID: shared.NewID(), Context: map[string]any{}}
	targets := scopedom.RunTargets{Targets: []string{"a.example"}}
	svc.recordScopeSnapshot(ctx, run, targets)
	if run.Context[runContextScopeSnapshot] != "abc" || len(rec.got.Targets) != 1 {
		t.Fatalf("snapshot not recorded: %v %v", run.Context, rec.got)
	}

	rec.err = errors.New("db down")
	run = &scanrun.Run{ID: shared.NewID(), TenantID: shared.NewID(), Context: map[string]any{}}
	svc.recordScopeSnapshot(ctx, run, targets)
	if _, ok := run.Context[runContextScopeSnapshot]; ok {
		t.Fatal("a failed snapshot must not name a hash")
	}
	if w, _ := run.Context["dispatch_warnings"].([]string); len(w) != 1 {
		t.Fatalf("a failed snapshot must be a run warning: %v", run.Context)
	}

	// Not wired: nothing happens.
	(&Service{logger: logger.NewNop()}).recordScopeSnapshot(ctx, run, scopedom.RunTargets{})

	// A run is marked as having a record only when records are written, so
	// that an absent record reads as missing; a caller cannot set the mark.
	marked := map[string]any{}
	svc.expectScopeRecord(marked)
	forged := map[string]any{scanrun.RunContextKeyScopeRecord: true}
	(&Service{}).expectScopeRecord(forged)
	if marked[scanrun.RunContextKeyScopeRecord] != true || len(forged) != 0 {
		t.Fatalf("record mark: %v %v", marked, forged)
	}
}
