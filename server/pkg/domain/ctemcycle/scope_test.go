package ctemcycle

import (
	"slices"
	"testing"
	"time"
)

func TestServiceIDsAndScopeKind(t *testing.T) {
	const a = "4f1c2a8e-3b6d-4c1e-9f0a-1b2c3d4e5f60"
	const b = "0a1b2c3d-4e5f-4061-8728-394a5b6c7d8e"
	charter := map[string]any{"in_scope_services": []any{a, "Payments API", "", b, "urn:uuid:" + a, "{" + b + "}", 7}}
	ids, other := ServiceIDs(charter)
	if !slices.Equal(ids, []string{a, b}) || len(other) != 3 || other[0] != "Payments API" {
		t.Fatalf("ids = %v, other = %v", ids, other)
	}
	if ScopeKind(charter) != ScopeServices {
		t.Fatalf("kind = %q", ScopeKind(charter))
	}
	// No usable service id means the whole organization, as activation does.
	for _, c := range []map[string]any{nil, {}, {"in_scope_services": []any{"Payments"}}, {"in_scope_services": "x"}} {
		if got := ScopeKind(c); got != ScopeOrganization {
			t.Fatalf("ScopeKind(%v) = %q, want organization", c, got)
		}
	}
}

func TestOrganizationWideKeys(t *testing.T) {
	values := map[string]float64{
		MetricScopeAssets: 2, MetricServiceScoped: 1, MetricP0OpenAtClose: 1,
		MetricRiskAfter: 40, MetricScopeDriftSize: 3, MetricFindingsResolved: 5,
	}
	if got := OrganizationWideKeys(false, values); got != nil {
		t.Fatalf("whole organization cycle: %v", got)
	}
	if got := OrganizationWideKeys(true, values); !slices.Equal(got, []string{MetricRiskAfter, MetricScopeDriftSize}) {
		t.Fatalf("services cycle: %v", got)
	}
	delete(values, MetricServiceScoped)
	if got := OrganizationWideKeys(true, values); !slices.Contains(got, MetricP0OpenAtClose) {
		t.Fatalf("figures stored before the marker: %v", got)
	}
	delete(values, MetricScopeAssets)
	if got := OrganizationWideKeys(true, values); !slices.Contains(got, MetricFindingsResolved) {
		t.Fatalf("figures stored before any narrowing: %v", got)
	}
}

func TestEvaluateCharter_ScopeDecidesWhatCanJudge(t *testing.T) {
	criteria := []CharterSuccessCriterion{
		{Name: "no P0", Metric: "P0 open", Target: "0"},
		{Name: "cut risk", Metric: "risk reduction", Target: ">= 10%"},
	}
	set := CycleMetricSet{MetricScopeAssets: 1, MetricServiceScoped: 1, MetricP0OpenAtClose: 0, MetricRiskReductionPct: 50}
	ev := EvaluateCharter(criteria, set, time.Now())
	if ev.Met != 1 || ev.NotMeasurable != 1 || ev.Criteria[1].Reason != ReasonOrganizationWide || !ev.ServiceScoped {
		t.Fatalf("services cycle: %+v", ev)
	}
	delete(set, MetricServiceScoped)
	if ev := EvaluateCharter(criteria, set, time.Now()); ev.Met != 2 {
		t.Fatalf("whole organization cycle judges organization figures: %+v", ev)
	}
	ev = EvaluateCharter(criteria, CycleMetricSet{MetricScopeAssets: 0}, time.Now())
	if ev.NotMeasurable != 2 || ev.CompletionRate != nil || ev.MeasuredOn != MeasuredOnNoAssets {
		t.Fatalf("no assets: %+v", ev)
	}
}

func TestCharterEvaluationView(t *testing.T) {
	rate := 100.0
	stored := &CharterEvaluation{
		MeasuredOn: MeasuredOnCycleScope, Met: 2, CompletionRate: &rate,
		Criteria: []CriterionEvaluation{
			{MetricKey: MetricFindingsResolved, Outcome: CriterionMet},
			{MetricKey: MetricP0OpenAtClose, Outcome: CriterionMet},
		},
	}
	if got := stored.View(false, false); got != stored {
		t.Fatal("a whole organization cycle shows what was stored")
	}
	got := stored.View(true, false)
	if got.Met != 1 || got.NotMeasurable != 1 || got.Criteria[1].Outcome != CriterionNotMeasurable {
		t.Fatalf("services cycle stored before the rule: %+v", got)
	}
	got = stored.View(false, true)
	if got.Met != 0 || got.NotMeasurable != 2 || got.CompletionRate != nil || got.MeasuredOn != MeasuredOnNoAssets {
		t.Fatalf("no assets: %+v", got)
	}
	if stored.Met != 2 || stored.Criteria[0].Outcome != CriterionMet {
		t.Fatal("the stored evaluation was changed")
	}
}
