package ctemcycle

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func approx(t *testing.T, name string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 0.01 {
		t.Errorf("%s = %.4f, want %.4f", name, got, want)
	}
}

func TestComputeMaturity_TransparentBreakdown(t *testing.T) {
	base := time.Now().UTC()
	cycles := []CycleMetrics{
		{ // previous cycle: only MTTR matters for the trend component
			CycleID: shared.NewID(), Name: "Q1", ClosedAt: base.Add(-90 * 24 * time.Hour),
			Metrics: map[string]float64{MetricMTTRHours: 20},
		},
		{ // latest cycle drives the level components
			CycleID: shared.NewID(), Name: "Q2", ClosedAt: base,
			Metrics: map[string]float64{
				MetricFindingsOpened:     10,
				MetricFindingsResolved:   8,
				MetricPClassChurn:        2,
				MetricScopeDriftSize:     0,
				MetricValidationCoverage: 75,
				MetricMTTRHours:          10,
			},
		},
	}

	b := ComputeMaturity(cycles)

	if b.CyclesAnalyzed != 2 {
		t.Fatalf("CyclesAnalyzed = %d, want 2", b.CyclesAnalyzed)
	}
	if len(b.Components) != 5 {
		t.Fatalf("want 5 components, got %d", len(b.Components))
	}

	// Effective (renormalized) weights must sum to 1.0 so the composite stays
	// on a 0–100 scale. scope_stability is excluded (drift source deferred), so
	// the four active components' base weights are renormalized by /0.90.
	var weightSum float64
	byName := make(map[string]MaturityComponent, len(b.Components))
	for _, c := range b.Components {
		weightSum += c.Weight
		byName[c.Name] = c
		// Contribution must equal score*weight — the whole point of the
		// transparent breakdown.
		approx(t, c.Name+".contribution", c.Contribution, c.Score*c.Weight)
	}
	approx(t, "weightSum", weightSum, 1.0)

	// Active components carry base/0.90; scope_stability is excluded (weight 0).
	const norm = 0.90
	approx(t, "validation_coverage.weight", byName["validation_coverage"].Weight, WeightValidationCoverage/norm)
	approx(t, "resolution_throughput.weight", byName["resolution_throughput"].Weight, WeightResolutionThroughput/norm)
	approx(t, "mttr_trend.weight", byName["mttr_trend"].Weight, WeightMTTRTrend/norm)
	approx(t, "priority_stability.weight", byName["priority_stability"].Weight, WeightPriorityStability/norm)
	approx(t, "scope_stability.weight", byName["scope_stability"].Weight, 0)

	// Per-component sub-scores.
	approx(t, "validation_coverage.score", byName["validation_coverage"].Score, 75)
	approx(t, "resolution_throughput.score", byName["resolution_throughput"].Score, 80) // 8/10
	approx(t, "mttr_trend.score", byName["mttr_trend"].Score, 75)                       // 20→10 = 50% better
	approx(t, "priority_stability.score", byName["priority_stability"].Score, 80)       // 1-2/10
	approx(t, "scope_stability.score", byName["scope_stability"].Score, 100)            // drift 0 (reported, weight 0)

	// Composite = sum of contributions, over renormalized weights.
	want := (75*WeightValidationCoverage + 80*WeightResolutionThroughput +
		75*WeightMTTRTrend + 80*WeightPriorityStability) / norm
	approx(t, "score", b.Score, want)
	// A healthy tenant should still score high.
	if b.Score < 70 {
		t.Errorf("healthy tenant score = %.2f, want >= 70", b.Score)
	}

	// Stage coverage from the latest cycle: all five exercised.
	if b.StageCoverage.CoveredCount != 5 {
		t.Errorf("CoveredCount = %d, want 5 (%#v)", b.StageCoverage.CoveredCount, b.StageCoverage)
	}
}

func TestComputeMaturity_Empty(t *testing.T) {
	b := ComputeMaturity(nil)
	if b.Score != 0 || b.CyclesAnalyzed != 0 || len(b.Components) != 0 {
		t.Fatalf("empty maturity should be zero-valued, got %#v", b)
	}
}

func TestComputeMaturity_NoPriorCycleMTTRExcluded(t *testing.T) {
	cycles := []CycleMetrics{{
		CycleID: shared.NewID(), Name: "only", ClosedAt: time.Now().UTC(),
		Metrics: map[string]float64{MetricMTTRHours: 42, MetricFindingsOpened: 1},
	}}
	b := ComputeMaturity(cycles)
	for _, c := range b.Components {
		if c.Name == "mttr_trend" {
			// No prior cycle → mttr_trend carries no measured direction, so it
			// is excluded from the composite (weight 0), not scored a hollow 50.
			approx(t, "mttr_trend.weight(no prior)", c.Weight, 0)
			approx(t, "mttr_trend.contribution(no prior)", c.Contribution, 0)
			return
		}
	}
	t.Fatal("mttr_trend component missing")
}

// TestComputeMaturity_TrivialCycleNearZero pins the fix: a tenant with a single
// trivial closed cycle (nothing opened, nothing resolved, no coverage, no prior)
// used to score ~35 because scope_stability handed a fixed +10 and the hollow
// neutral-MTTR/priority defaults padded the rest. It must now score near 0.
func TestComputeMaturity_TrivialCycleNearZero(t *testing.T) {
	cycles := []CycleMetrics{{
		CycleID: shared.NewID(), Name: "trivial", ClosedAt: time.Now().UTC(),
		Metrics: map[string]float64{
			MetricFindingsOpened:     0,
			MetricFindingsResolved:   0,
			MetricPClassChurn:        0,
			MetricScopeDriftSize:     0,
			MetricValidationCoverage: 0,
			MetricMTTRHours:          0,
		},
	}}
	b := ComputeMaturity(cycles)

	if b.Score >= 20 {
		t.Fatalf("trivial-cycle score = %.2f, want < 20 (near 0)", b.Score)
	}

	// Only measured components may carry weight; unscorable ones are excluded.
	byName := make(map[string]MaturityComponent, len(b.Components))
	var weightSum float64
	for _, c := range b.Components {
		byName[c.Name] = c
		weightSum += c.Weight
		approx(t, c.Name+".contribution", c.Contribution, c.Score*c.Weight)
	}
	// scope_stability (deferred), mttr_trend (no prior) and priority_stability
	// (nothing opened) must all be excluded.
	approx(t, "scope_stability.weight", byName["scope_stability"].Weight, 0)
	approx(t, "mttr_trend.weight", byName["mttr_trend"].Weight, 0)
	approx(t, "priority_stability.weight", byName["priority_stability"].Weight, 0)
	// Nothing opened and nothing resolved: 0 of 0 is no sample (UX-161).
	approx(t, "resolution_throughput.weight", byName["resolution_throughput"].Weight, 0)
	// The remaining active component still renormalizes to sum 1.0.
	approx(t, "weightSum", weightSum, 1.0)
	// The active component scores 0 here → composite is exactly 0.
	approx(t, "score", b.Score, 0)
}

// A cycle in which nothing could be measured (nothing opened, resolved or
// fixed) scores no component at all: the client then says the overall cannot
// be computed yet instead of a failing 0/100 at weight 100% (UX-161).
func TestComputeMaturity_IdleCycleScoresNothing(t *testing.T) {
	b := ComputeMaturity([]CycleMetrics{{CycleID: shared.NewID(), ClosedAt: time.Now().UTC(),
		Metrics: map[string]float64{MetricFindingsOpened: 0, MetricFindingsResolved: 0}}})
	for _, c := range b.Components {
		if c.Weight != 0 {
			t.Errorf("%s is weighted %.2f in a cycle with nothing to measure", c.Name, c.Weight)
		}
	}
	approx(t, "score", b.Score, 0)
	// Resolving backlog with nothing new is still full credit.
	backlog := ComputeMaturity([]CycleMetrics{{CycleID: shared.NewID(), ClosedAt: time.Now().UTC(),
		Metrics: map[string]float64{MetricFindingsOpened: 0, MetricFindingsResolved: 3}}})
	for _, c := range backlog.Components {
		if c.Name == "resolution_throughput" {
			approx(t, "backlog.weight", c.Weight, 1)
			approx(t, "backlog.score", c.Score, 100)
		}
	}
}

// A cycle that remediated nothing has no MTTR and no validation coverage
// sample. mttr_trend must not read that as MTTR falling to 0 h (a perfect
// 100), and validation coverage must not be scored on an empty sample.
func TestComputeMaturity_NoRemediationIsNotMeasured(t *testing.T) {
	now := time.Now().UTC()
	cycles := []CycleMetrics{
		{CycleID: shared.NewID(), Name: "prev", ClosedAt: now.Add(-30 * 24 * time.Hour),
			Metrics: map[string]float64{MetricMTTRHours: 40, MetricFindingsOpened: 5, MetricFindingsResolved: 2, MetricValidationCoverage: 50}},
		{CycleID: shared.NewID(), Name: "latest", ClosedAt: now,
			Metrics: map[string]float64{MetricFindingsOpened: 5, MetricFindingsResolved: 0}},
	}
	b := ComputeMaturity(cycles)
	for _, c := range b.Components {
		switch c.Name {
		case "mttr_trend", "validation_coverage":
			approx(t, c.Name+".weight(no sample)", c.Weight, 0)
			approx(t, c.Name+".contribution(no sample)", c.Contribution, 0)
		}
	}
}

// Every component says how it was derived with a stable code, so a client
// words it in the reader's language instead of showing the English sentence
// (or a metric key) on a page in another language.
func TestComputeMaturity_DetailCodes(t *testing.T) {
	base := time.Now().UTC()
	scored := ComputeMaturity([]CycleMetrics{
		{CycleID: shared.NewID(), ClosedAt: base.Add(-time.Hour), Metrics: map[string]float64{MetricMTTRHours: 20}},
		{CycleID: shared.NewID(), ClosedAt: base, Metrics: map[string]float64{
			MetricFindingsOpened: 10, MetricFindingsResolved: 8, MetricPClassChurn: 2,
			MetricValidationCoverage: 75, MetricMTTRHours: 10,
		}},
	})
	idle := ComputeMaturity([]CycleMetrics{{CycleID: shared.NewID(), ClosedAt: base, Metrics: map[string]float64{}}})

	want := map[string][2]string{ // component -> {scored cycle, idle single cycle}
		"validation_coverage":   {MaturityDetailValidationShare, MaturityDetailNoRemediation},
		"resolution_throughput": {MaturityDetailResolutionRatio, MaturityDetailNoFindingsMoved},
		"mttr_trend":            {MaturityDetailMTTRDirection, MaturityDetailNoRemediation},
		"priority_stability":    {MaturityDetailPriorityChurn, MaturityDetailNoFindingsOpened},
		"scope_stability":       {MaturityDetailScopeReportedOnly, MaturityDetailScopeReportedOnly},
	}
	for i, b := range []MaturityBreakdown{scored, idle} {
		for _, c := range b.Components {
			w, ok := want[c.Name]
			if !ok {
				t.Fatalf("component %q has no expected code", c.Name)
			}
			if c.DetailCode != w[i] {
				t.Errorf("case %d %s: DetailCode = %q, want %q", i, c.Name, c.DetailCode, w[i])
			}
			if c.Detail == "" {
				t.Errorf("case %d %s: empty English fallback", i, c.Name)
			}
			for _, raw := range []string{"findings_", "p_class_churn", "unscored"} {
				if strings.Contains(c.Detail, raw) {
					t.Errorf("case %d %s: Detail %q shows a raw metric key or jargon %q", i, c.Name, c.Detail, raw)
				}
			}
		}
	}

	noPrior := ComputeMaturity([]CycleMetrics{{CycleID: shared.NewID(), ClosedAt: base, Metrics: map[string]float64{MetricMTTRHours: 5}}})
	for _, c := range noPrior.Components {
		if c.Name == "mttr_trend" && c.DetailCode != MaturityDetailNoPriorCycle {
			t.Errorf("mttr_trend without a prior cycle: %q, want %q", c.DetailCode, MaturityDetailNoPriorCycle)
		}
	}
}
