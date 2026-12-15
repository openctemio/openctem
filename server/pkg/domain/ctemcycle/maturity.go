package ctemcycle

// CTEM-program maturity, made TRANSPARENT.
//
// A single "maturity score" is close to useless if an operator cannot
// see WHY it is what it is. So instead of an opaque number we return a
// breakdown: each component carries its raw metric value, a normalized
// 0–100 sub-score, its (effective) weight, and the resulting
// contribution. The composite is just the sum of contributions —
// reproducible by hand.
//
// The score must reflect only MEASURED signal. Each component declares a
// base weight, but a component is folded in only when it actually has an
// input to measure; the ACTIVE base weights are then renormalized to sum
// to 1.0 so the composite stays on a 0–100 scale. A component that is
// currently unscorable is still REPORTED (for transparency) but with an
// effective weight of 0, so it contributes nothing:
//
//	base weights   validation_coverage   0.30  // are fixes proven?
//	               resolution_throughput 0.25  // resolved / opened
//	               mttr_trend            0.20  // is MTTR improving?
//	               priority_stability    0.15  // low P-class churn
//	               scope_stability       0.10  // low scope drift
//
// When every component is active the effective weights are base/0.90 —
// e.g. a fully-scored tenant weights validation_coverage 0.30/0.90.
// scope_stability's drift source is deferred (always 0), so it carries
// no measured signal and is permanently excluded from Score until that
// source is wired — otherwise it would hand every tenant a fixed +10.
// mttr_trend is excluded when there is no prior cycle to compare against,
// and priority_stability is excluded when no findings were opened (there
// is then no prioritization work to be "stable" about) — either would
// otherwise inflate an inactive tenant toward a hollow ~35.
//
// Only the metrics defined in review.go feed the score. CTEM stage
// coverage is reported ALONGSIDE (StageCoverage) as an explainability
// aid but is deliberately NOT folded into the weighted number, so the
// score means exactly one thing: the quality of the measured program.
//
// Weights are intentionally simple, visible and tunable — change a
// const, the breakdown re-explains itself.
const (
	WeightValidationCoverage   = 0.30
	WeightResolutionThroughput = 0.25
	WeightMTTRTrend            = 0.20
	WeightPriorityStability    = 0.15
	WeightScopeStability       = 0.10 // reported only; excluded from Score (drift source deferred)
)

// MaturityComponent is one transparent, weighted input to the composite.
type MaturityComponent struct {
	Name         string  `json:"name"`
	RawValue     float64 `json:"raw_value"`    // underlying metric value
	Score        float64 `json:"score"`        // normalized 0–100
	Weight       float64 `json:"weight"`       // effective 0..1; active weights sum to 1.0
	Contribution float64 `json:"contribution"` // score * weight
	Detail       string  `json:"detail"`       // how the sub-score was derived (English)
	// DetailCode names Detail so a client words it in the reader's language
	// (one of the MaturityDetail* codes); Detail is the English fallback.
	DetailCode string `json:"detail_code"`
}

// Codes of MaturityComponent.Detail. Stable: clients map them to their own
// words, so a code is never renamed, only added.
const (
	MaturityDetailValidationShare   = "validation_share"
	MaturityDetailNoRemediation     = "no_remediation"
	MaturityDetailResolutionRatio   = "resolution_ratio"
	MaturityDetailNoPriorCycle      = "no_prior_cycle"
	MaturityDetailMTTRDirection     = "mttr_direction"
	MaturityDetailNoFindingsOpened  = "no_findings_opened"
	MaturityDetailNoFindingsMoved   = "no_findings_moved"
	MaturityDetailPriorityChurn     = "priority_churn"
	MaturityDetailScopeReportedOnly = "scope_reported_only"
)

// CTEMStageCoverage records which of the five CTEM stages the latest
// closed cycle exercised, derived from the six metrics. Reported for
// transparency; not part of the weighted score.
type CTEMStageCoverage struct {
	Scoping        bool `json:"scoping"`        // a scope was frozen at activation
	Discovery      bool `json:"discovery"`      // findings were opened
	Prioritization bool `json:"prioritization"` // priority classes were applied/changed
	Validation     bool `json:"validation"`     // closed findings carried evidence
	Mobilization   bool `json:"mobilization"`   // findings were resolved
	CoveredCount   int  `json:"covered_count"`  // 0..5
}

// MaturityBreakdown is the full, explainable maturity result.
type MaturityBreakdown struct {
	Score          float64             `json:"score"` // sum of contributions, 0–100
	Components     []MaturityComponent `json:"components"`
	StageCoverage  CTEMStageCoverage   `json:"ctem_stage_coverage"`
	CyclesAnalyzed int                 `json:"cycles_analyzed"`
}

// ComputeMaturity builds the transparent breakdown from a tenant's
// closed cycles, ordered by closed_at ASCENDING. Level components read
// the latest cycle; trend components compare the latest to the prior
// cycle. Returns a zero-score breakdown when no cycles are given.
func ComputeMaturity(cycles []CycleMetrics) MaturityBreakdown {
	out := MaturityBreakdown{CyclesAnalyzed: len(cycles)}
	if len(cycles) == 0 {
		return out
	}
	latest := cycles[len(cycles)-1]
	var prev *CycleMetrics
	if len(cycles) >= 2 {
		prev = &cycles[len(cycles)-2]
	}

	opened := latest.Value(MetricFindingsOpened)
	resolved := latest.Value(MetricFindingsResolved)
	churn := latest.Value(MetricPClassChurn)
	drift := latest.Value(MetricScopeDriftSize)
	coverage, hasCoverage := latest.Lookup(MetricValidationCoverage)
	mttr, hasMTTR := latest.Lookup(MetricMTTRHours)

	// Each component declares a base weight and whether it is currently
	// scorable. Inactive components are reported but weighted 0; the active
	// base weights are renormalized to sum to 1.0 in finalize.
	var comps []weighted

	// 1. Validation coverage — already a percentage; scorable when the cycle
	// remediated something (no remediated finding = no sample, excluded).
	covDetail, covCode := "Share of fixed findings that have proof of the fix", MaturityDetailValidationShare
	if !hasCoverage {
		covDetail, covCode = "No finding was fixed this cycle, so this is not scored", MaturityDetailNoRemediation
	}
	comps = append(comps, weighted{active: hasCoverage, c: MaturityComponent{
		Name: "validation_coverage", RawValue: coverage, Score: clamp(coverage, 0, 100),
		Weight: WeightValidationCoverage,
		Detail: covDetail, DetailCode: covCode,
	}})

	// 2. Resolution throughput — resolved / opened, clamped to 100%. Scorable
	// when the cycle opened or resolved something; with neither there is no
	// sample (0 of 0 is not a failing 0), so it is excluded like the others.
	ratio := 0.0
	switch {
	case opened > 0:
		ratio = resolved / opened
	case resolved > 0:
		ratio = 1 // resolved backlog with nothing newly opened → full credit
	}
	tpActive := opened > 0 || resolved > 0
	tpDetail, tpCode := "Findings resolved this cycle compared with findings opened", MaturityDetailResolutionRatio
	if !tpActive {
		tpDetail, tpCode = "No finding was opened or resolved this cycle, so this is not scored", MaturityDetailNoFindingsMoved
	}
	comps = append(comps, weighted{active: tpActive, c: MaturityComponent{
		Name: "resolution_throughput", RawValue: ratio, Score: clamp(ratio*100, 0, 100),
		Weight:     WeightResolutionThroughput,
		Detail:     tpDetail,
		DetailCode: tpCode,
	}})

	// 3. MTTR trend — only scorable with a prior cycle to compare against,
	// and only when both cycles remediated something. Without a direction to
	// measure it is excluded rather than reading a hollow neutral 50, and a
	// cycle that fixed nothing (no MTTR sample) never reads as a 100% drop.
	mttrScore := 0.0
	mttrDetail := "No earlier cycle to compare with, so this is not scored yet"
	mttrCode := MaturityDetailNoPriorCycle
	mttrActive := false
	if !hasMTTR {
		mttrDetail, mttrCode = "No finding was fixed this cycle, so this is not scored", MaturityDetailNoRemediation
	} else if prev != nil {
		if p, ok := prev.Lookup(MetricMTTRHours); ok && p > 0 {
			improvement := (p - mttr) / p // >0 means MTTR fell
			mttrScore = clamp(50+50*improvement, 0, 100)
			mttrDetail, mttrCode = "Whether time to fix went down since the last cycle (lower is better)", MaturityDetailMTTRDirection
			mttrActive = true
		}
	}
	comps = append(comps, weighted{active: mttrActive, c: MaturityComponent{
		Name: "mttr_trend", RawValue: mttr, Score: mttrScore,
		Weight: WeightMTTRTrend, Detail: mttrDetail, DetailCode: mttrCode,
	}})

	// 4. Priority stability — low P-class churn relative to work opened. Only
	// scorable when findings were opened; with none there is no prioritization
	// work to be "stable" about, so it is excluded rather than reading a
	// hollow 100.
	priScore := 0.0
	priDetail, priCode := "No finding was opened this cycle, so this is not scored", MaturityDetailNoFindingsOpened
	priActive := opened > 0
	if priActive {
		priScore = 100 * (1 - clamp(churn/opened, 0, 1))
		priDetail, priCode = "How rarely findings changed priority class, compared with findings opened", MaturityDetailPriorityChurn
	}
	comps = append(comps,
		weighted{active: priActive, c: MaturityComponent{
			Name: "priority_stability", RawValue: churn, Score: priScore,
			Weight: WeightPriorityStability, Detail: priDetail, DetailCode: priCode,
		}},
		// 5. Scope stability — scope_drift_size now counts new external
		// assets per cycle (RFC-036 §6.9), but its ratio to findings_opened is
		// not a meaningful score, so the component stays reported-only until
		// a scoring rule for asset drift is agreed. Excluded from Score.
		weighted{active: false, c: MaturityComponent{
			Name: "scope_stability", RawValue: drift,
			Score:      100 * (1 - clamp(drift/nonZero(opened), 0, 1)),
			Weight:     WeightScopeStability,
			Detail:     "Shown for reference only, not part of the score: new external assets this cycle",
			DetailCode: MaturityDetailScopeReportedOnly,
		}})

	out.finalize(comps)
	out.StageCoverage = stageCoverage(latest)
	return out
}

// weighted pairs a component with whether it currently carries measured
// signal (and so participates in the weighted composite).
type weighted struct {
	c      MaturityComponent
	active bool
}

// finalize renormalizes the ACTIVE base weights to sum to 1.0, fills each
// component's effective weight + contribution, and rolls the active
// contributions into the composite Score. Inactive components are appended
// with weight 0 / contribution 0. If no component is active, Score is 0.
func (b *MaturityBreakdown) finalize(comps []weighted) {
	var activeWeight float64
	for _, w := range comps {
		if w.active {
			activeWeight += w.c.Weight
		}
	}
	for _, w := range comps {
		c := w.c
		if w.active && activeWeight > 0 {
			c.Weight /= activeWeight
			c.Contribution = c.Score * c.Weight
			b.Score += c.Contribution
		} else {
			c.Weight = 0
			c.Contribution = 0
		}
		b.Components = append(b.Components, c)
	}
}

// stageCoverage derives CTEM stage coverage from a cycle's metrics. A
// closed cycle necessarily went through activation (scope frozen), so
// Scoping is always true here.
func stageCoverage(c CycleMetrics) CTEMStageCoverage {
	sc := CTEMStageCoverage{
		Scoping:        true,
		Discovery:      c.Value(MetricFindingsOpened) > 0,
		Prioritization: c.Value(MetricPClassChurn) > 0,
		Validation:     c.Value(MetricValidationCoverage) > 0,
		Mobilization:   c.Value(MetricFindingsResolved) > 0,
	}
	for _, ok := range []bool{sc.Scoping, sc.Discovery, sc.Prioritization, sc.Validation, sc.Mobilization} {
		if ok {
			sc.CoveredCount++
		}
	}
	return sc
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// nonZero returns v, or 1 when v <= 0, so it is safe as a divisor.
func nonZero(v float64) float64 {
	if v <= 0 {
		return 1
	}
	return v
}
