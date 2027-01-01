package cirun

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// judgeForStrangers judges added new and old findings that were there before
// and returns the verdict as its job and its comment show it to strangers,
// plus the stored one.
func judgeForStrangers(t *testing.T, newOnly bool, added, old []cirun.RunFinding) (pub *Verdict, comment string, stored *Verdict) {
	t.Helper()
	p := cirun.DefaultGatePolicy()
	p.Mode, p.NewFindingsOnly, p.FailOnSeverity = cirun.ModeEnforce, newOnly, "high"
	isNew := map[string]bool{}
	for _, f := range added {
		isNew[f.Fingerprint] = true
	}
	v := &Verdict{Links: VerdictLinks{Findings: listURL}, GateVerdict: cirun.Evaluate(cirun.GateInput{Policy: p,
		Findings: append(append([]cirun.RunFinding{}, old...), added...), NewFingerprints: isNew, BaselineBranch: "main", BaselineKnown: true})}
	v.linkNotShown()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	stored = &Verdict{} // what the comment is written from later
	if err := json.Unmarshal(raw, stored); err != nil {
		t.Fatal(err)
	}
	pub = JobVerdict(&cirun.Run{PullRequest: "7", Visibility: "public"}, stored)
	return pub, summaryMarkdown(pub, "https://console.example.com/run"), stored
}

func libraryFindings(prefix string, libraries, each int) (out []cirun.RunFinding) {
	for l := range libraries {
		for n := range each {
			out = append(out, cirun.RunFinding{ID: shared.NewID(), Fingerprint: fmt.Sprintf("%s-%d-%d", prefix, l, n),
				Title: fmt.Sprintf("%s-TITLE-%d-%d", prefix, l, n), Severity: "high", Status: "new", FindingType: "vulnerability", Source: "sca",
				FilePath: prefix + "/go.mod", Package: fmt.Sprintf("%s-pkg-%d", prefix, l), PackageVersion: "7.7.7", PackageType: "golang",
				FixAvailable: true, FixedVersions: []string{"8.8.8"}})
		}
	}
	return out
}

func secretFindings(prefix string, n int) (out []cirun.RunFinding) {
	for i := range n {
		out = append(out, cirun.RunFinding{ID: shared.NewID(), Fingerprint: fmt.Sprintf("%s-%d", prefix, i), Title: prefix + "-TITLE",
			Severity: "high", Status: "new", FindingType: "secret", Source: "secret", FilePath: prefix + "/a.env", StartLine: i + 1, SecretType: prefix + "-kind"})
	}
	return out
}

// everything a stranger can read of the verdict.
func strangerText(t *testing.T, pub *Verdict, comment string) string {
	t.Helper()
	raw, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n" + comment
}

func TestPublicVerdictTellsNothingMoreAboutOldFindings(t *testing.T) {
	added := libraryFindings("added", 1, 3)
	for _, tc := range []struct {
		name    string
		newOnly bool
		few     []cirun.RunFinding
		many    []cirun.RunFinding
	}{
		{"old secrets that only inform", true, secretFindings("old", 60), secretFindings("old", 90)},
		{"old libraries that block", false, libraryFindings("old", 60, 1), libraryFindings("old", 90, 1)},
		{"as many in one old library as in thirty", false, libraryFindings("old", 1, 30), libraryFindings("old", 30, 1)},
		{"many vulnerabilities in few old libraries", false, libraryFindings("old", 2, 45), libraryFindings("old", 3, 30)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, ac, _ := judgeForStrangers(t, tc.newOnly, added, tc.few)
			b, bc, _ := judgeForStrangers(t, tc.newOnly, added, tc.many)
			for _, s := range []string{strangerText(t, a, ac), strangerText(t, b, bc)} {
				for _, leak := range []string{"old-pkg", "old-TITLE", "old/", "old-kind"} {
					if strings.Contains(s, leak) {
						t.Errorf("%q reached strangers:\n%s", leak, s)
					}
				}
			}
			// The numbers of the summary were always public. Without them, the
			// two verdicts must read the same: nothing else tells how many old
			// problems or old libraries there are.
			summary := a.Summary
			for _, v := range []*Verdict{a, b} {
				if v.Summary.NotShown != 0 || v.Summary.NotShownBlocking != 0 {
					t.Errorf("not shown counts old findings: %+v", v.Summary)
				}
			}
			b.Summary = summary
			// Its heading counts from the summary; it is compared below.
			a.Markdown, b.Markdown = "", ""
			if x, y := strangerText(t, a, summaryMarkdown(a, "")), strangerText(t, b, summaryMarkdown(b, "")); x != y {
				t.Errorf("strangers can tell the two apart:\n%s\n---\n%s", x, y)
			}
			if !strings.Contains(ac, "added\\-pkg\\-0 7\\.7\\.7") {
				t.Errorf("the change's own library is listed:\n%s", ac)
			}
			if !strings.Contains(ac, "because this repository is public") {
				t.Errorf("the comment says that details are left out:\n%s", ac)
			}
		})
	}
}

func TestPublicVerdictCountsNewFindingsNotShown(t *testing.T) {
	// 70 new libraries with 2 findings each, 40 old secrets: 50 lines are
	// kept, 20 new libraries (40 findings) are not.
	pub, comment, stored := judgeForStrangers(t, true, libraryFindings("added", 70, 2), secretFindings("old", 40))
	if stored.Summary.NotShown != 80 || stored.Summary.NotShownBlocking != 40 {
		t.Fatalf("the stored verdict counts all: %+v", stored.Summary)
	}
	if pub.Summary.NotShown != 40 || pub.Summary.NotShownBlocking != 40 {
		t.Errorf("want the 40 new ones, got %+v", pub.Summary)
	}
	if !strings.Contains(strangerText(t, pub, comment), "40 more problems are not shown here, 40 of them blocking: "+strings.ReplaceAll(listURL, "&", `\u0026`)) {
		t.Errorf("the job's line counts the new ones:\n%+v", pub.Reasons[len(pub.Reasons)-1])
	}
	// The comment lists 20 lines: 30 more libraries.
	if !strings.Contains(comment, "100 more problems are not shown here, 100 of them blocking.") {
		t.Errorf("got:\n%s", comment)
	}
}

func TestPublicVerdictWithoutComparison(t *testing.T) {
	_, _, stored := judgeForStrangers(t, false, nil, libraryFindings("old", 80, 1))
	pub := publicVerdict(&cirun.Run{Visibility: "public"}, stored, "public") // a push
	if pub.Summary.NotShown != 0 || pub.Summary.NotShownBlocking != 0 || len(pub.Reasons) != 1 {
		t.Errorf("want one line without a count, got %+v %+v", pub.Summary, pub.Reasons)
	}
}
