package automation

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestSuccessRate_IsAFractionOfRuns(t *testing.T) {
	w := &Workflow{}
	if w.SuccessRate() != 0 {
		t.Fatalf("no runs: %v", w.SuccessRate())
	}
	w.RecordRun(shared.NewID(), string(RunStatusCompleted))
	w.RecordRun(shared.NewID(), string(RunStatusFailed))
	w.RecordRun(shared.NewID(), string(RunStatusCompleted))
	w.RecordRun(shared.NewID(), string(RunStatusCompleted))
	if w.SuccessRate() != 0.75 {
		t.Fatalf("success rate = %v, want 0.75", w.SuccessRate())
	}
}

// Counters that drifted in storage (more successes than runs) never give a
// rate above 1, and the next run writes consistent counters back.
func TestRecordRun_NormalizesDriftedCounters(t *testing.T) {
	w := &Workflow{TotalRuns: 100, SuccessfulRuns: 171, FailedRuns: 40}
	if w.SuccessRate() != 1 {
		t.Fatalf("drifted counters: rate %v, want clamped 1", w.SuccessRate())
	}
	w.RecordRun(shared.NewID(), string(RunStatusFailed))
	if w.TotalRuns != 101 || w.SuccessfulRuns != 100 || w.FailedRuns != 1 {
		t.Fatalf("counters = %d/%d/%d, want 101/100/1", w.TotalRuns, w.SuccessfulRuns, w.FailedRuns)
	}
	if w.SuccessfulRuns+w.FailedRuns > w.TotalRuns || w.SuccessfulRuns < 0 || w.FailedRuns < 0 {
		t.Fatalf("inconsistent counters after a run: %+v", w)
	}
}
