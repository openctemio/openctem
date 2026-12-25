package cirun

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// libraryRun is a run with n library findings that block, each with as many
// fixed versions of the given length.
func libraryRun(n, versions, length int) GateInput {
	fixed := make([]string, versions)
	for i := range fixed {
		fixed[i] = fmt.Sprintf("%0*d", length, i)
	}
	p := DefaultGatePolicy()
	p.Mode, p.FailOnSeverity = ModeEnforce, "high"
	in := GateInput{Policy: p, Now: time.Now(), NewFingerprints: map[string]bool{}, BaselineKnown: true}
	for i := range n {
		fp := fmt.Sprintf("%064d", i)
		in.NewFingerprints[fp] = true
		in.Findings = append(in.Findings, RunFinding{ID: shared.NewID(), Fingerprint: fp, Status: "new", Severity: "high",
			Title: "CVE-2031-10000: a flaw in the parser of the library lets a request read memory", RuleID: "CVE-2031-10000",
			FindingType: "vulnerability", Source: "sca", ToolName: "trivy", FilePath: "services/api/package-lock.json",
			Package: fmt.Sprintf("library-%d", i%400), PackageVersion: "1.2.3", PackageType: "npm", FixAvailable: true, FixedVersions: fixed})
	}
	return in
}

// The largest run that can be judged again is a number of findings, never a
// size: what a library line needs must not take that away from a run.
func TestLargestSnapshotIsRejudged(t *testing.T) {
	in := libraryRun(MaxSnapshotFindings, 20, 64) // the most KnownFixes keeps
	v := Evaluate(in)
	raw, err := json.Marshal(NewJudgeSnapshot(in, "").WithBlocked(v))
	if err != nil {
		t.Fatal(err)
	}
	if limit := 16 << 20; len(raw) > limit {
		t.Errorf("the snapshot takes %d bytes, over %d", len(raw), limit)
	}
	snap, err := ParseJudgeSnapshot(raw)
	if err != nil {
		t.Fatalf("the largest run is not judged again: %v", err)
	}
	for i := range in.Findings {
		in.Findings[i].Status = DecisionFalsePositive
	}
	got, _, err := Rejudge(snap, in.Findings, nil, in.Now, nil)
	if err != nil || got.Verdict != VerdictPass {
		t.Fatalf("decisions on all of them do not open the run: %v %+v", err, got.Summary)
	}

	raw, _ = json.Marshal(NewJudgeSnapshot(libraryRun(MaxSnapshotFindings+1, 1, 5), ""))
	if _, err := ParseJudgeSnapshot(raw); !errors.Is(err, ErrNotRejudgeable) {
		t.Errorf("one finding more: %v", err)
	}
}
