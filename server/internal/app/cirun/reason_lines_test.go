package cirun

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

const listURL = "https://console.example.com/findings?asset_id=a&branch_only=true"

func manyLines(n int) *Verdict {
	v := &Verdict{Links: VerdictLinks{Findings: listURL}}
	v.Verdict, v.Baseline.Known, v.Policy.NewFindingsOnly = cirun.VerdictFail, true, true
	for i := range n {
		v.Reasons = append(v.Reasons, cirun.GateReason{Code: cirun.ReasonSeverity, Severity: "high",
			Title: fmt.Sprintf("Injection %d", i), File: "app.py", Line: i + 1})
	}
	v.Summary.Blocking = n
	return v
}

var libraryLine = cirun.GateReason{Code: cirun.ReasonSeverity, Severity: "critical", File: "requirements.txt", Count: 72,
	Title: "pillow 8.0.0: 72 blocking vulnerabilities, worst critical", Message: "move to 12.3.0",
	Package: "pillow", PackageVersion: "8.0.0", FixedVersion: "12.3.0"}

func TestSummaryMarkdownSaysHowManyAreNotShown(t *testing.T) {
	// 25 lines, the last one a library with 72 findings; 7 findings (3
	// blocking) were already left out of the verdict.
	v := manyLines(24)
	v.Reasons = append(v.Reasons, libraryLine, cirun.GateReason{Code: cirun.ReasonNotShown, Message: "7 more"},
		cirun.GateReason{Code: cirun.ReasonNoBaseline, Message: "nothing to compare with"})
	v.Summary.Blocking, v.Summary.NotShown, v.Summary.NotShownBlocking = 24+72+3, 7, 3
	got := summaryMarkdown(v, "https://console.example.com/run")
	if want := "- 83 more problems are not shown here, 79 of them blocking. [See them all](" + listURL + ")\n"; !strings.Contains(got, want) {
		t.Errorf("lacks %q:\n%s", want, got)
	}
	if !strings.Contains(got, "nothing to compare with") {
		t.Error("a reason about the run itself is always shown")
	}
	if n := strings.Count(got, "Injection"); n != 20 {
		t.Errorf("want 20 lines, got %d", n)
	}

	v = manyLines(1)
	v.Reasons = append(v.Reasons, libraryLine)
	v.Summary.Blocking = 73
	got = summaryMarkdown(v, "")
	if strings.Contains(got, "not shown") {
		t.Errorf("everything is shown:\n%s", got)
	}
	if !strings.Contains(got, "72 blocking vulnerabilities, worst critical: move to 12\\.3\\.0") {
		t.Errorf("the library line lacks the version to move to:\n%s", got)
	}
}

// A verdict stored before lines were grouped: 54 blocking, 50 stored.
func TestSummaryMarkdownOldVerdict(t *testing.T) {
	v := manyLines(50)
	v.Summary.Blocking = 54
	if got := summaryMarkdown(v, ""); !strings.Contains(got, "34 more problems are not shown here, 34 of them blocking") {
		t.Errorf("got:\n%s", got)
	}
}

func TestLinkNotShown(t *testing.T) {
	v := &Verdict{Links: VerdictLinks{Findings: listURL}}
	v.Reasons = []cirun.GateReason{{Code: cirun.ReasonNotShown, Message: "4 more problems are not shown here"}}
	v.linkNotShown()
	if r := v.Reasons[0]; r.URL != listURL || !strings.HasSuffix(r.Message, ": "+listURL) {
		t.Errorf("got %+v", r)
	}
}

func TestPublicVerdictLibraryLine(t *testing.T) {
	old := libraryLine
	old.PreExisting = true
	v := manyLines(1)
	v.Reasons = append(v.Reasons, old)
	v.Summary.Blocking = 73
	run := &cirun.Run{PullRequest: "7", Visibility: "public"}
	out := publicVerdict(run, v, "public")
	r := out.Reasons[1]
	if r.Package != "" || r.PackageVersion != "" || r.FixedVersion != "" || r.Count != 0 || r.Title != "" || r.File != "" {
		t.Errorf("an older problem's details reached a public repository: %+v", r)
	}
	got := summaryMarkdown(out, "https://console.example.com/run")
	if !strings.Contains(got, "72 more problem(s) are not listed here") || strings.Contains(got, "pillow") {
		t.Errorf("got:\n%s", got)
	}
	if strings.Contains(got, "not shown here") {
		t.Errorf("counted twice:\n%s", got)
	}
}
