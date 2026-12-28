package cirun

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A stored snapshot gives back the gate input it was taken from: judging
// the same findings again from the snapshot gives the same verdict, for
// every kind of input it records (baseline comparison, run failures,
// missing capabilities, the policy as applied).
func TestJudgeSnapshot_RoundTripSameVerdict(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	setAt := now.Add(-48 * time.Hour)
	high := RunFinding{ID: shared.NewID(), Fingerprint: "high", Severity: "high", Status: "new"}
	old := RunFinding{ID: shared.NewID(), Fingerprint: "old", Severity: "critical", Status: "confirmed"}
	kev := RunFinding{ID: shared.NewID(), Fingerprint: "kev", Severity: "low", IsInKEV: true, Status: "new"}
	def := DefaultGatePolicy()
	all := def
	all.NewFindingsOnly = false
	cases := map[string]GateInput{
		"new findings against a baseline": {Policy: def, PolicySource: ScopeDefault, Findings: []RunFinding{high, old, kev},
			NewFingerprints: map[string]bool{"high": true, "kev": true, "old": false}, BaselineKnown: true,
			BaselineBranch: "main", BaselineSetAt: &setAt, Now: now},
		"no baseline, everything new": {Policy: all, PolicySource: ScopeTenant, Findings: []RunFinding{old}, Now: now},
		"scan failure and missing capability": {Policy: def, PolicySource: ScopeDefault, Findings: nil, ScanFailures: 2,
			NoResults: true, ScanGaps: []ScanGap{{Capability: "secrets", State: ScanGapMissing}}, Now: now},
		"clean": {Policy: def, PolicySource: ScopeDefault, Findings: []RunFinding{old},
			NewFingerprints: map[string]bool{}, BaselineKnown: true, BaselineBranch: "main", Now: now},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			want := Evaluate(in)
			raw, err := json.Marshal(NewJudgeSnapshot(in, ""))
			if err != nil {
				t.Fatal(err)
			}
			snap, err := ParseJudgeSnapshot(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got, _, err := Rejudge(snap, in.Findings, nil, now, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("re-judged verdict differs:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// Only the decisions differ in a re-judge: a final decision opens the run,
// the run's own failures (a scan failure here) stay, and a request that is
// still pending (the finding's status unchanged) changes nothing.
func TestRejudge_DecisionsOnly(t *testing.T) {
	now := time.Now().UTC()
	crit := RunFinding{ID: shared.NewID(), Fingerprint: "c", Severity: "critical", Status: "new"}
	in := GateInput{Policy: DefaultGatePolicy(), PolicySource: ScopeDefault, Findings: []RunFinding{crit}, Now: now}
	first := Evaluate(in)
	if first.Verdict != VerdictFail {
		t.Fatalf("first verdict %s", first.Verdict)
	}
	snap := NewJudgeSnapshot(in, "")

	// Pending false-positive request: the status is still "new".
	if v := rj(t, snap, []RunFinding{crit}, nil, now, nil); v.Verdict != VerdictFail {
		t.Fatal("a pending request reopened the run")
	}
	decided := crit
	decided.Status = DecisionFalsePositive
	if v := rj(t, snap, []RunFinding{decided}, nil, now, nil); v.Verdict != VerdictPass {
		t.Fatalf("a final false positive did not reopen: %+v", v)
	}
	// Accepted without an end date never opens the gate.
	accepted := crit
	accepted.Status = DecisionAccepted
	if v := rj(t, snap, []RunFinding{accepted}, nil, now, nil); v.Verdict != VerdictFail {
		t.Fatal("an accepted risk without an end date reopened the run")
	}

	failed := in
	failed.ScanFailures = 1
	fsnap := NewJudgeSnapshot(failed, "")
	if v := rj(t, fsnap, []RunFinding{decided}, nil, now, nil); v.Verdict != VerdictFail {
		t.Fatal("a re-judge cleared the run's scan failure")
	}
}

// A snapshot that cannot be used is never re-judged (fail closed).
func TestParseJudgeSnapshot_FailClosed(t *testing.T) {
	for name, raw := range map[string]string{
		"none":       "",
		"garbage":    "{",
		"version 1":  `{"v":1}`,
		"newer":      `{"v":3}`,
		"incomplete": `{"v":1,"incomplete":true}`,
	} {
		if _, err := ParseJudgeSnapshot([]byte(raw)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// The commit's check is the strictest of each pipeline's latest verdict: a
// later verdict of a pipeline replaces its earlier one, and an extra clean
// run on the commit (another pipeline the pull request added) never turns
// a failing commit green.
func TestCommitAggregate(t *testing.T) {
	p1, p2 := shared.NewID(), shared.NewID()
	t0 := time.Now().UTC()
	t1 := t0.Add(time.Minute)
	oldFail := Run{ID: shared.NewID(), PipelineID: &p1, Verdict: VerdictFail, EvaluatedAt: &t0}
	newPass := Run{ID: shared.NewID(), PipelineID: &p1, Verdict: VerdictPass, EvaluatedAt: &t1}
	failing := Run{ID: shared.NewID(), PipelineID: &p2, Verdict: VerdictFail, EvaluatedAt: &t0}
	clean := Run{ID: shared.NewID(), Verdict: VerdictPass, EvaluatedAt: &t1}
	noVerdict := Run{ID: shared.NewID()}

	latest := LatestPerPipeline([]Run{oldFail, newPass, failing, clean, noVerdict})
	if len(latest) != 3 {
		t.Fatalf("latest = %d runs, want one per pipeline with a verdict", len(latest))
	}
	for _, r := range latest {
		if r.ID == oldFail.ID {
			t.Fatal("an older verdict of a pipeline counted")
		}
	}
	if !CommitFails(latest, nil) {
		t.Fatal("an extra clean run turned the failing commit green")
	}
	if CommitFails(latest, map[shared.ID]string{failing.ID: VerdictPass}) {
		t.Fatal("the commit still fails after its failing run was revised")
	}
}

// The owners are told about a reopen that unblocks a secret, a
// known-exploited or a critical finding, and only about the decided ones.
func TestSeriousReopen(t *testing.T) {
	secret, low := shared.NewID(), shared.NewID()
	prev := blockedByReasons(GateVerdict{Reasons: []GateReason{
		{Code: ReasonSecret, FindingID: secret.String(), Severity: "low"},
		{Code: ReasonSeverity, FindingID: low.String(), Severity: "high"},
	}})
	if !SeriousReopen(prev, []shared.ID{secret}) {
		t.Fatal("a decided secret is not serious")
	}
	if SeriousReopen(prev, []shared.ID{low}) {
		t.Fatal("a decided high finding counted as serious")
	}
	if SeriousReopen(prev, nil) {
		t.Fatal("nothing decided counted as serious")
	}
}

func rj(t *testing.T, s JudgeSnapshot, live []RunFinding, o *GateOverride, now time.Time, u func(shared.ID) string) GateVerdict {
	t.Helper()
	v, _, err := Rejudge(s, live, o, now, u)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A re-judge reads only the decisions from the findings as they are now:
// a lower severity, a KEV flag cleared, an EPSS drop or a fix that appeared
// since never opens the run; a judged finding that is gone makes the run
// not re-judgeable (fail closed).
func TestRejudge_FindingFactsFrozen(t *testing.T) {
	now := time.Now().UTC()
	epss := 0.9
	crit := RunFinding{ID: shared.NewID(), Fingerprint: "c", Severity: "critical", Status: "new"}
	kev := RunFinding{ID: shared.NewID(), Fingerprint: "k", Severity: "low", IsInKEV: true, EPSSScore: &epss, Status: "new"}
	pol := DefaultGatePolicy()
	ep := 0.5
	pol.EPSSThreshold = &ep
	in := GateInput{Policy: pol, PolicySource: ScopeDefault, Findings: []RunFinding{crit, kev}, Now: now}
	if Evaluate(in).Verdict != VerdictFail {
		t.Fatal("the first verdict does not fail")
	}
	snap := NewJudgeSnapshot(in, "")
	low := 0.01
	lowered := []RunFinding{crit, kev}
	lowered[0].Severity = "info"
	lowered[1].IsInKEV, lowered[1].EPSSScore, lowered[1].FixAvailable = false, &low, true
	if v := rj(t, snap, lowered, nil, now, nil); v.Verdict != VerdictFail {
		t.Fatalf("live finding facts opened the run: %+v", v)
	}
	if _, _, err := Rejudge(snap, []RunFinding{crit}, nil, now, nil); !errors.Is(err, ErrNotRejudgeable) {
		t.Fatalf("a judged finding that is gone: %v", err)
	}
	decided := []RunFinding{crit, kev}
	decided[0].Status, decided[1].Status = DecisionFalsePositive, DecisionFalsePositive
	if v := rj(t, snap, decided, nil, now, nil); v.Verdict != VerdictPass {
		t.Fatalf("decisions on both did not open the run: %+v", v)
	}
	big := make([]RunFinding, MaxSnapshotFindings+1)
	for i := range big {
		big[i] = RunFinding{ID: shared.NewID(), Fingerprint: "b", Severity: "low", Status: "new"}
	}
	raw, _ := json.Marshal(NewJudgeSnapshot(GateInput{Policy: pol, Findings: big, Now: now}, ""))
	if _, err := ParseJudgeSnapshot(raw); err == nil {
		t.Fatal("a snapshot over the findings cap is re-judgeable")
	}
}
