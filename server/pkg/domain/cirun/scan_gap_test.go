package cirun

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Only an expected scan that is certainly missing fails the gate; the others
// are notes that say what to do.
func TestEvaluate_ScanGaps(t *testing.T) {
	policy := DefaultGatePolicy()
	policy.Mode = ModeEnforce
	for _, c := range []struct {
		state, code, verdict string
		says                 []string
	}{
		{ScanGapMissing, ReasonMissingCapability, VerdictFail, []string{"SCA", "Add the sca job"}},
		{ScanGapNotStated, ReasonCapabilityNotStated, VerdictPass, []string{"SCA", "trivy ran", "scan --capability sca"}},
		{ScanGapNotSeenYet, ReasonCapabilityNotSeenYet, VerdictPass, []string{"SCA", "Coverage on the CI/CD page"}},
	} {
		in := GateInput{Policy: policy, Now: time.Now(), ScanGaps: []ScanGap{{Capability: "sca", State: c.state, Tool: "trivy"}}}
		raw, err := json.Marshal(NewJudgeSnapshot(in, ""))
		if err != nil {
			t.Fatal(err)
		}
		snap, err := ParseJudgeSnapshot(raw)
		if err != nil {
			t.Fatal(err)
		}
		// Judged now, and judged again from the stored snapshot.
		for _, v := range []GateVerdict{Evaluate(in), Evaluate(snap.Input(nil, nil, in.Now, nil))} {
			if v.Verdict != c.verdict || len(v.Reasons) != 1 || v.Reasons[0].Code != c.code {
				t.Fatalf("%s: verdict %s, reasons %+v", c.state, v.Verdict, v.Reasons)
			}
			if v.Reasons[0].Blocks() != (c.verdict == VerdictFail) {
				t.Errorf("%s: Blocks() = %v", c.state, v.Reasons[0].Blocks())
			}
			for _, w := range c.says {
				if !strings.Contains(v.Reasons[0].Message, w) {
					t.Errorf("%s: %q does not say %q", c.state, v.Reasons[0].Message, w)
				}
			}
		}
	}
	// A snapshot from before the states: its missing scans still fail.
	old := JudgeSnapshot{Policy: SnapshotPolicy{Mode: ModeEnforce}, MissingCapabilities: []string{"iac"}}
	if v := Evaluate(old.Input(nil, nil, time.Now(), nil)); v.Verdict != VerdictFail || v.Reasons[0].Code != ReasonMissingCapability {
		t.Errorf("old snapshot: %s %+v", v.Verdict, v.Reasons)
	}
}

func TestWithoutFailed(t *testing.T) {
	gaps := []ScanGap{{Capability: "sca", State: ScanGapMissing}, {Capability: "iac", State: ScanGapMissing}}
	if got := WithoutFailed(gaps, []CapabilityState{{Name: "sca"}}); len(got) != 1 || got[0].Capability != "iac" {
		t.Errorf("got %+v, want iac only", got)
	}
}

// One report that did not say what it did is enough not to know.
func TestSanitizeTools_Stated(t *testing.T) {
	said, silent := ToolLabel{Name: "trivy", Sources: []string{"iac"}, Stated: true}, ToolLabel{Name: "Trivy", Sources: []string{"container"}}
	for _, c := range []struct {
		in   []ToolLabel
		want bool
	}{{[]ToolLabel{said, said}, true}, {[]ToolLabel{said, silent}, false}, {[]ToolLabel{silent, said}, false}} {
		if got := SanitizeTools(c.in); len(got) != 1 || got[0].Stated != c.want {
			t.Errorf("%+v: got %+v, want stated %v", c.in, got, c.want)
		}
	}
}

func TestComputeCoverage_Unknown(t *testing.T) {
	now := time.Now()
	repo := RepositoryRef{ID: shared.NewID()}
	obs := []CoverageObservation{
		{RepositoryAssetID: repo.ID, Capability: CapabilitySCA, At: now, SourceKind: SourceScan, Unknown: true},
		{RepositoryAssetID: repo.ID, Capability: CapabilityIaC, At: now, SourceKind: SourceScan, Unknown: true},
		{RepositoryAssetID: repo.ID, Capability: CapabilityIaC, At: now.Add(-48 * time.Hour), SourceKind: SourceScan},
	}
	row := ComputeCoverage([]RepositoryRef{repo}, obs, nil, nil, now, StatusPolicy{})[0]
	got := map[Capability]CoverageState{}
	for _, c := range row.Capabilities {
		got[c.Capability] = c.State
	}
	if got[CapabilitySCA] != CoverageUnknown || got[CapabilityIaC] != CoverageFresh || got[CapabilitySAST] != CoverageNever {
		t.Errorf("states %v, want sca unknown, iac fresh (proven), sast never", got)
	}
}
