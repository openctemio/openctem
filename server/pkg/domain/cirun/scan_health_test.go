package cirun

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
)

// The verdict carries which scanner failed and why (scan_problems), so the
// console can explain a degraded pipeline instead of showing only a count.
func TestEvaluateCarriesScanProblems(t *testing.T) {
	failed := FailedCapabilities([]CapabilityState{
		{Name: "sast", Tool: "semgrep", State: "uploaded"},
		{Name: "sca", Tool: "trivy", State: "failed", Reason: "timeout"},
		{Name: "secrets", Tool: "gitleaks\x00\u202e", State: "NOT_UPLOADED", Reason: "http_413"},
	})
	v := Evaluate(GateInput{Policy: DefaultGatePolicy(), FailedCapabilities: failed, BaselineKnown: true, Now: time.Now()})
	if len(v.ScanProblems) != 2 {
		t.Fatalf("scan problems = %+v, want the two not clean", v.ScanProblems)
	}
	if got := v.ScanProblems[0]; got.Name != "sca" || got.Tool != "trivy" || got.State != "failed" || got.Reason != "timeout" {
		t.Fatalf("first problem = %+v", got)
	}
	// Labels are sanitized: control and format characters dropped, state lowered.
	if got := v.ScanProblems[1]; got.Tool != "gitleaks" || got.State != "not_uploaded" || got.Reason != "http_413" {
		t.Fatalf("second problem = %+v", got)
	}
	if v.Verdict != VerdictFail {
		t.Fatalf("a failed capability must fail the gate: %s", v.Verdict)
	}
	// A clean run has none (the field is omitted from the stored verdict).
	if clean := Evaluate(GateInput{Policy: DefaultGatePolicy(), BaselineKnown: true, Now: time.Now()}); clean.ScanProblems != nil {
		t.Fatalf("clean run scan problems = %+v", clean.ScanProblems)
	}
}

// The scan problems a verdict stores are bounded like the capability states.
func TestFailedCapabilitiesBounded(t *testing.T) {
	in := make([]CapabilityState, MaxCapabilityStates+10)
	long := make([]byte, 300)
	for i := range long {
		long[i] = 'a'
	}
	for i := range in {
		in[i] = CapabilityState{Name: string(long), Tool: string(long), State: "failed", Reason: string(long)}
	}
	out := FailedCapabilities(in)
	if len(out) != MaxCapabilityStates {
		t.Fatalf("len = %d", len(out))
	}
	if c := out[0]; len(c.Name) > 64 || len(c.Tool) > 64 || len(c.Reason) > 64 {
		t.Fatalf("labels not capped: %d %d %d", len(c.Name), len(c.Tool), len(c.Reason))
	}
}

// An outdated runner's assessment names the release line it was judged
// against, so the console can say which version to move to.
func TestAssessHealthReasonsAndVersions(t *testing.T) {
	now := time.Now()
	at := now.Add(-time.Hour)
	two, zero := 2, 0
	pol := StatusPolicy{LatestVersion: "0.9.0", MinVersion: "0.5.0"}
	cases := []struct {
		name    string
		p       Pipeline
		reasons []string
		health  Health
	}{
		{"clean", Pipeline{LastRunAt: &at, LastScanFailures: &zero, SensorVersion: "0.9.0"}, nil, HealthOK},
		{"scanner errors", Pipeline{LastRunAt: &at, LastScanFailures: &two, SensorVersion: "0.9.0"}, []string{ReasonScannerErrors}, HealthDegraded},
		{"outdated", Pipeline{LastRunAt: &at, LastScanFailures: &zero, SensorVersion: "0.4.0"}, []string{ReasonOutdated}, HealthDegraded},
		{"both", Pipeline{LastRunAt: &at, LastScanFailures: &two, SensorVersion: "0.4.0"}, []string{ReasonScannerErrors, ReasonOutdated}, HealthDegraded},
	}
	for _, c := range cases {
		a := c.p.Assess(now, pol)
		if a.Health != c.health || len(a.HealthReasons) != len(c.reasons) {
			t.Fatalf("%s: health %s reasons %v", c.name, a.Health, a.HealthReasons)
		}
		for i := range c.reasons {
			if a.HealthReasons[i] != c.reasons[i] {
				t.Fatalf("%s: reasons %v", c.name, a.HealthReasons)
			}
		}
		if a.MinVersion != "0.5.0" || a.LatestVersion != "0.9.0" {
			t.Fatalf("%s: versions %q %q", c.name, a.MinVersion, a.LatestVersion)
		}
		if c.health == HealthDegraded && a.Status != PipelineDegraded {
			t.Fatalf("%s: status %s", c.name, a.Status)
		}
	}
	if a := (&Pipeline{LastRunAt: &at, SensorVersion: "0.4.0"}).Assess(now, pol); a.VersionStatus != sensor.VersionUnsupported {
		t.Fatalf("version status %s", a.VersionStatus)
	}
}
