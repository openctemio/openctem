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
}

func (s stubLoweringDates) ControlLoweringEndsAt(context.Context, shared.ID) (*time.Time, error) {
	return s.ends, s.err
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
