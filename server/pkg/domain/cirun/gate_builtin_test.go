package cirun

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The built-in policy warns for an organization the gate never judged under
// it and enforces once it has; nothing else differs.
func TestBuiltinGatePolicy_WarnUntilJudged(t *testing.T) {
	warn, enforce := BuiltinGatePolicy(false), BuiltinGatePolicy(true)
	if warn.Mode != ModeWarn || enforce.Mode != ModeEnforce {
		t.Fatalf("modes: never judged %q, judged %q", warn.Mode, enforce.Mode)
	}
	warn.Mode = ModeEnforce
	if warn.FailOnSeverity != enforce.FailOnSeverity || warn.FailOnKEV != enforce.FailOnKEV ||
		warn.NewFindingsOnly != enforce.NewFindingsOnly || warn.BaselineSecretsBlock != enforce.BaselineSecretsBlock {
		t.Fatalf("only the mode may differ: %+v vs %+v", warn, enforce)
	}
	if DefaultGatePolicy().Mode != ModeEnforce {
		t.Fatal("DefaultGatePolicy is the judged organization's policy")
	}
}

// A saved mode wins over the built-in one; a layer that does not set the mode
// keeps the built-in mode.
func TestResolveOn_BuiltinModeOnlyWhereNothingSetsIt(t *testing.T) {
	now := time.Now()
	repoID := shared.NewID()
	repoSev := GatePolicy{ID: shared.NewID(), ScopeType: ScopeRepository, ScopeID: &repoID, Enabled: true,
		FailOnSeverity: "critical", Fields: []string{FieldFailOnSeverity}}
	res := ResolveOn(BuiltinGatePolicy(false), []GatePolicy{repoSev}, now)
	if res.Policy.Mode != ModeWarn || res.Field(FieldMode).Source != ScopeDefault || res.Policy.FailOnSeverity != "critical" {
		t.Fatalf("repository severity over the warn built-in: %+v", res.Policy)
	}
	org := DefaultGatePolicy()
	org.ID, org.ScopeType, org.Mode = shared.NewID(), ScopeTenant, ModeEnforce
	if res := ResolveOn(BuiltinGatePolicy(false), []GatePolicy{org}, now); res.Policy.Mode != ModeEnforce {
		t.Fatalf("a saved enforce mode lost to the built-in: %q", res.Policy.Mode)
	}
	org.Mode = ModeWarn
	if res := ResolveOn(BuiltinGatePolicy(true), []GatePolicy{org}, now); res.Policy.Mode != ModeWarn {
		t.Fatalf("a saved warn mode lost to the built-in: %q", res.Policy.Mode)
	}
	// Resolve keeps the judged built-in (enforce) for callers that pass none.
	if Resolve(nil, now).Policy.Mode != ModeEnforce {
		t.Fatal("Resolve without a built-in must enforce")
	}
	// ResolveOn does not share the built-in's field list.
	b := BuiltinGatePolicy(false)
	_ = ResolveOn(b, nil, now)
	if len(b.Fields) != len(PolicyFields) {
		t.Fatal("ResolveOn changed the built-in policy passed in")
	}
}

// Under warn every blocking reason is reported and the run passes; a
// re-judge from the stored snapshot keeps the mode the run was judged with,
// whatever the built-in mode is now.
func TestBuiltinWarn_ReportsAndRejudgeKeepsMode(t *testing.T) {
	findings := []RunFinding{{ID: shared.NewID(), Fingerprint: "fp1", Title: "Bad", Severity: "high", FindingType: "vulnerability"}}
	for _, mode := range []string{ModeWarn, ModeEnforce} {
		p := BuiltinGatePolicy(mode == ModeEnforce)
		in := GateInput{Policy: p, PolicySource: ScopeDefault, Findings: findings, Now: time.Now()}
		v := Evaluate(in)
		want := VerdictFail
		if mode == ModeWarn {
			want = VerdictPass
		}
		if v.Verdict != want || v.Summary.Blocking == 0 || v.Policy.Mode != mode {
			t.Fatalf("%s: verdict %q blocking %d mode %q", mode, v.Verdict, v.Summary.Blocking, v.Policy.Mode)
		}
		if mode == ModeWarn && !v.WouldFail {
			t.Fatal("warn must report what would fail")
		}
		again := Evaluate(NewJudgeSnapshot(in, "").Input(findings, nil, time.Now(), nil))
		if again.Verdict != v.Verdict || again.Policy.Mode != mode {
			t.Fatalf("%s: re-judge changed the verdict: %q mode %q", mode, again.Verdict, again.Policy.Mode)
		}
	}
}
