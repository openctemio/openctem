package simulation

import (
	"math"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func newStatsSim(totalRuns int, detection, prevention float64) *Simulation {
	now := time.Now()
	return ReconstituteSimulation(shared.NewID(), shared.NewID(), "s", "", SimulationTypeAtomic, SimulationStatusActive,
		"", "", "", nil, nil, "", nil, nil, totalRuns, "", detection, prevention, nil, nil, now, now)
}

// The stored rates are the mean over all runs, not the last run's outcome.
func TestRecordRun_KeepsRunningMean(t *testing.T) {
	s := newStatsSim(0, 0, 0)
	s.RecordRun(string(RunResultDetected), 1, 1, 0)
	s.RecordRun(string(RunResultBypassed), 2, 0, 0)
	s.RecordRun(string(RunResultDetected), 3, 1, 0)
	s.RecordRun(string(RunResultPrevented), 4, 0, 1)

	if s.TotalRuns() != 4 {
		t.Fatalf("total runs = %d, want 4", s.TotalRuns())
	}
	if math.Abs(s.DetectionRate()-0.5) > 1e-9 {
		t.Errorf("detection rate = %v, want 0.5 (2 of 4 runs)", s.DetectionRate())
	}
	if math.Abs(s.PreventionRate()-0.25) > 1e-9 {
		t.Errorf("prevention rate = %v, want 0.25 (1 of 4 runs)", s.PreventionRate())
	}
}

// A value stored out of range is read back clamped and heals on the next run.
func TestRates_OutOfRangeStoredValueStaysInUnitRange(t *testing.T) {
	s := newStatsSim(3, 170, -2)
	if s.DetectionRate() != 1 || s.PreventionRate() != 0 {
		t.Fatalf("read clamp: got %v / %v", s.DetectionRate(), s.PreventionRate())
	}
	s.RecordRun(string(RunResultBypassed), 4, 0, 0)
	for _, r := range []float64{s.DetectionRate(), s.PreventionRate()} {
		if r < 0 || r > 1 {
			t.Fatalf("rate out of 0..1 after a run: %v", r)
		}
	}
	if math.Abs(s.DetectionRate()-0.75) > 1e-9 {
		t.Errorf("detection rate = %v, want 0.75", s.DetectionRate())
	}
}

// A run that sent nothing counts as a run and leaves the rates alone: they
// say what controls did.
func TestRecordExpectation_LeavesTheRates(t *testing.T) {
	s := newStatsSim(0, 0, 0)
	s.RecordExpectation()
	s.RecordExpectation()
	s.RecordRun(string(RunResultPrevented), 1, 0, 1)
	s.RecordExpectation()
	if s.TotalRuns() != 4 || s.DetectionRate() != 0 || s.PreventionRate() != 1 || s.LastResult() != "expected" {
		t.Fatalf("runs %d, rates %v and %v, last %q", s.TotalRuns(), s.DetectionRate(), s.PreventionRate(), s.LastResult())
	}
}
