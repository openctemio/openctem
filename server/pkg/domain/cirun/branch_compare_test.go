package cirun

import (
	"strings"
	"testing"
)

func TestNotComparableReason(t *testing.T) {
	full := func(tools ...string) *BranchScan { return &BranchScan{Tools: tools} }
	for name, c := range map[string]struct {
		def, b *BranchScan
		want   string
	}{
		"same tools, all stored":        {full("trivy", "opengrep"), full("opengrep", "trivy"), ""},
		"not judged yet":                {full("trivy"), &BranchScan{NotJudged: true, Tools: []string{"trivy"}}, NotComparableNotJudged},
		"not judged, one tool so far":   {full("trivy", "opengrep"), &BranchScan{NotJudged: true, Tools: []string{"trivy"}}, NotComparableNotJudged},
		"not judged, one refused":       {full("trivy"), &BranchScan{NotJudged: true, ResultsMissing: true}, NotComparableUploadRefused},
		"default not judged yet":        {&BranchScan{NotJudged: true, Tools: []string{"trivy"}}, full("trivy"), NotComparableDefaultNotJudged},
		"scanned outside CI":            {full("trivy"), &BranchScan{ToolsUnknown: true}, NotComparableDifferentTools},
		"default scanned outside CI":    {&BranchScan{ToolsUnknown: true}, full("trivy"), NotComparableDifferentTools},
		"both scanned outside CI":       {&BranchScan{ToolsUnknown: true}, &BranchScan{ToolsUnknown: true}, NotComparableDifferentTools},
		"default never scanned":         {nil, full("trivy"), NotComparableDefaultNotScanned},
		"default's results missing":     {&BranchScan{ResultsMissing: true}, full(), NotComparableDefaultIncomplete},
		"branch never scanned":          {full("trivy"), nil, NotComparableNeverScanned},
		"merge request":                 {full("trivy"), &BranchScan{ChangeOnly: true, Tools: []string{"trivy"}}, NotComparablePartial},
		"dependency upload not stored":  {full("trivy"), &BranchScan{ResultsMissing: true, Tools: []string{"trivy"}}, NotComparableUploadRefused},
		"a tool of the default missing": {full("trivy", "opengrep"), full("trivy"), NotComparableDifferentTools},
		"a tool the default never ran":  {full("trivy"), full("trivy", "opengrep"), NotComparableDifferentTools},
	} {
		if got := NotComparableReason(c.def, c.b); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// What a person reads when results were not stored: a sentence with the cause
// and what to do, no code of ours.
func TestUploadsNotStoredMessage(t *testing.T) {
	judged := func(in GateInput) string {
		in.Policy = GatePolicy{Mode: ModeEnforce}
		var all []string
		for _, r := range Evaluate(in).Reasons {
			all = append(all, r.Message)
		}
		return strings.Join(all, "\n")
	}
	got := judged(GateInput{UploadsNotApplied: 1, UploadErrors: []string{UploadErrorNotStorable}, ScanFailures: 1,
		FailedCapabilities: []CapabilityState{{Name: "sca", Tool: "trivy", State: "not_uploaded", Reason: "error"}}})
	for _, want := range []string{"The results of one scan could not be stored", "a fault of the platform, not of your code",
		"the sca (trivy) scan", "its results arrived but could not be stored"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing from:\n%s", want, got)
		}
	}
	for _, code := range []string{"not_storable", "unreadable", "not_uploaded", "upload(s)"} {
		if strings.Contains(got, code) {
			t.Errorf("the code %q is shown to a person:\n%s", code, got)
		}
	}
	got = judged(GateInput{UploadsNotApplied: 3, UploadErrors: []string{UploadErrorTooLarge, UploadErrorUnreadable, UploadErrorTooLarge}})
	if !strings.Contains(got, "The results of 3 scans") || strings.Count(got, "too large") != 1 || !strings.Contains(got, "not in a format") {
		t.Errorf("three uploads, two causes: %s", got)
	}
	// A verdict stored before the codes were kept.
	if got = judged(GateInput{UploadsNotApplied: 1}); !strings.Contains(got, "could not be stored") {
		t.Errorf("without a code: %s", got)
	}
}
