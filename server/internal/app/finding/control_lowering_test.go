package finding

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

var testTenant = shared.NewID()

type stubLoweringDates struct {
	ends *time.Time
	err  error
	// applied: the job has queued the organization's findings.
	applied bool
}

func (s stubLoweringDates) ControlLoweringEndsAt(context.Context, shared.ID) (*time.Time, error) {
	return s.ends, s.err
}

func (s stubLoweringDates) ControlLoweringDue(context.Context, shared.ID) (bool, error) {
	return !s.applied && s.ends != nil && !time.Now().Before(*s.ends), s.err
}

func loweringUntil(d time.Duration) stubLoweringDates {
	t := time.Now().Add(d)
	return stubLoweringDates{ends: &t}
}

type recordingAudit struct{ entries []PriorityAuditEntry }

func (r *recordingAudit) LogChange(_ context.Context, e PriorityAuditEntry) error {
	r.entries = append(r.entries, e)
	return nil
}

type recordingPublisher struct{ events []PriorityChangeEvent }

func (r *recordingPublisher) Publish(_ context.Context, e PriorityChangeEvent) error {
	r.events = append(r.events, e)
	return nil
}

// classifyProtected classifies a critical finding on a controlled public asset.
func classifyProtected(t *testing.T, dates ControlLoweringDates, mutate func(*vulnerability.Finding)) vulnerability.PriorityClass {
	t.Helper()
	f, a := criticalReachableFinding(t, testTenant)
	if mutate != nil {
		mutate(f)
	}
	svc := newControlSvc()
	svc.SetControlLookup(&stubControlLookup{assetID: a.ID(), reduction: 0.5})
	svc.SetControlLoweringDates(dates)
	if err := svc.ClassifyFinding(context.Background(), testTenant, f, a); err != nil {
		t.Fatalf("ClassifyFinding: %v", err)
	}
	return *f.PriorityClass()
}

func TestControl_LowersUntilTheDate(t *testing.T) {
	cases := map[string]struct {
		dates ControlLoweringDates
		want  vulnerability.PriorityClass
	}{
		"in the notice period": {loweringUntil(time.Hour), vulnerability.PriorityP2},
		"after it":             {loweringUntil(-time.Second), vulnerability.PriorityP1},
		"no notice period":     {stubLoweringDates{}, vulnerability.PriorityP1},
		"date not readable":    {stubLoweringDates{err: errors.New("down")}, vulnerability.PriorityP1},
	}
	for name, tc := range cases {
		if got := classifyProtected(t, tc.dates, nil); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestControl_SecretNeverLowered(t *testing.T) {
	secret := func(f *vulnerability.Finding) { f.SetFindingType(vulnerability.FindingTypeSecret) }
	with := classifyProtected(t, loweringUntil(time.Hour), secret)
	without := classifyProtected(t, stubLoweringDates{}, secret)
	if with != without {
		t.Fatalf("a leaked secret was lowered in the notice period: %s, want %s", with, without)
	}
}

// A finding that moves up when the rule ends gets its history entry with the
// reason in plain words, and no event of its own: the organization gets one
// summary.
func TestControl_ChangeHasHistoryEntryAndNoEvent(t *testing.T) {
	for _, from := range []vulnerability.PriorityClass{vulnerability.PriorityP2, vulnerability.PriorityP3} {
		f, a := criticalReachableFinding(t, testTenant)
		f.SetPriorityClassification(from, "old")
		audit := &recordingAudit{}
		events := &recordingPublisher{}
		svc := NewPriorityClassificationService(nil, nil, nil, nil, stubRuleRepo{}, audit, logger.NewNop())
		svc.SetControlLookup(&stubControlLookup{assetID: a.ID(), reduction: 0.5})
		svc.SetChangePublisher(events)

		ctx := scoring.WithControlRule(context.Background())
		if err := svc.ClassifyFinding(ctx, testTenant, f, a); err != nil {
			t.Fatalf("ClassifyFinding: %v", err)
		}
		if len(audit.entries) != 1 {
			t.Fatalf("history entries = %d, want 1", len(audit.entries))
		}
		e := audit.entries[0]
		if e.PreviousClass == nil || *e.PreviousClass != from || e.NewClass != vulnerability.PriorityP1 ||
			!strings.Contains(e.Reason, vulnerability.ControlNotAppliedReason) {
			t.Fatalf("history entry %+v", e)
		}
		if len(events.events) != 0 {
			t.Fatalf("per-finding events = %d, want none", len(events.events))
		}
	}
}

// The counts never report a finding overdue by the change: its date only gets
// closer, and never before today plus the window of its new class.
func TestControlLoweringTally_NothingOverdueAtOnce(t *testing.T) {
	now := time.Now().UTC()
	window := 10 * 24 * time.Hour
	deadline := func(_ *vulnerability.Finding, _ vulnerability.PriorityClass, from time.Time) time.Time {
		return from.Add(window)
	}
	out := &ControlLoweringImpact{}
	for _, old := range []time.Duration{90 * 24 * time.Hour, 2 * 24 * time.Hour, -24 * time.Hour} {
		f, _ := criticalReachableFinding(t, testTenant)
		f.SetSLADeadline(now.Add(old))
		pctx := vulnerability.PriorityContext{Severity: vulnerability.SeverityCritical, IsProtected: true, IsReachable: true, IsInternetAccessible: true}
		tallyControlLowering(out, nil, findingContext{finding: f, pctx: pctx}, deadline, now)
	}
	if out.Raised != 3 || out.ToP1 != 3 || out.DeadlinesCloser != 1 || out.OverdueAtOnce != 0 || out.DueWithin7Days != 1 {
		t.Fatalf("impact %+v", *out)
	}
}

// After the end date and before the job has queued the findings, a recompute
// already counts as the control rule's; before it and once applied it does not.
func TestControl_RecomputeBetweenTheEndDateAndTheApply(t *testing.T) {
	past, future := loweringUntil(-time.Minute), loweringUntil(time.Hour)
	applied := loweringUntil(-time.Minute)
	applied.applied = true
	unreadable := loweringUntil(-time.Minute)
	unreadable.err = errors.New("down")
	for name, tc := range map[string]struct {
		dates ControlLoweringDates
		want  bool
	}{
		"end date passed, not applied": {past, true},
		"in the notice period":         {future, false},
		"applied":                      {applied, false},
		"no notice period":             {stubLoweringDates{}, false},
		"date not readable":            {unreadable, false},
	} {
		svc := NewPriorityClassificationService(nil, nil, nil, nil, stubRuleRepo{}, &recordingAudit{}, logger.NewNop())
		svc.SetControlLoweringDates(tc.dates)
		got := scoring.ControlRuleFrom(svc.ControlRuleContext(context.Background(), testTenant))
		if got != tc.want {
			t.Errorf("%s: control rule recompute = %v, want %v", name, got, tc.want)
		}
	}
}

type ctxSLA struct{ control []bool }

func (s *ctxSLA) ApplyBatch(ctx context.Context, _ shared.ID, _ []*vulnerability.Finding) error {
	s.control = append(s.control, scoring.ControlRuleFrom(ctx))
	return nil
}

// A severity change recomputes an existing finding too, so the same gap
// applies to it.
func TestControl_SeverityRecomputeAfterTheEndDate(t *testing.T) {
	f, a := criticalReachableFinding(t, testTenant)
	f.SetPriorityClassification(vulnerability.PriorityP2, "old")
	events := &recordingPublisher{}
	cls := NewPriorityClassificationService(nil, nil, nil, nil, stubRuleRepo{}, &recordingAudit{}, logger.NewNop())
	cls.SetControlLookup(&stubControlLookup{assetID: a.ID(), reduction: 0.5})
	cls.SetControlLoweringDates(loweringUntil(-time.Minute))
	cls.SetChangePublisher(events)
	sla := &ctxSLA{}
	svc := &VulnerabilityService{priorityClassifier: cls, slaApplier: sla, assetRepo: oneAsset{a: a}, logger: logger.NewNop()}

	svc.recomputePriority(context.Background(), f, false)

	if len(sla.control) != 1 || !sla.control[0] || len(events.events) != 0 {
		t.Fatalf("control rule at the deadline step %v, per-finding events %d", sla.control, len(events.events))
	}
}
