package ingest

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// SECURITY: a value without quotes is masked on receipt in every place a
// finding carries code, whatever produced it, and the finding
// keeps the key the code gave as received.
func TestRedactReportSecrets_UnquotedValueMaskedKeyKept(t *testing.T) {
	const pw = "example-value-1"
	line := "DB_PASSWORD=" + pw
	loc := func() *ctis.FindingLocation {
		return &ctis.FindingLocation{Path: "deploy/app.env", StartLine: 3, Snippet: line, ContextSnippet: "MODE=fast\n" + line}
	}
	rep := &ctis.Report{Tool: &ctis.Tool{Name: "trivy"}, Findings: []ctis.Finding{{
		Type: ctis.FindingTypeWeakness, RuleID: "r", Location: loc(),
		RelatedLocations: []*ctis.FindingLocation{loc()},
		Stacks:           []*ctis.StackTrace{{Frames: []*ctis.StackFrame{{Location: loc()}}}},
		Attachments:      []*ctis.Attachment{{Regions: []*ctis.FindingLocation{loc()}}},
		DataFlow: &ctis.DataFlow{Sources: []ctis.DataFlowLocation{{Path: "deploy/app.env", Line: 3, Content: line,
			ContextSnippet: line, ContextStartLine: 1}}},
	}}}
	before := vulnerability.SASTSnippetHash(sastInput("asset", &rep.Findings[0], 0))
	redactReportSecrets(rep)
	f := &rep.Findings[0]
	got := []string{f.DataFlow.Sources[0].Content, f.DataFlow.Sources[0].ContextSnippet}
	for _, l := range []*ctis.FindingLocation{f.Location, f.RelatedLocations[0], f.Stacks[0].Frames[0].Location, f.Attachments[0].Regions[0]} {
		got = append(got, l.Snippet, l.ContextSnippet)
	}
	for i, s := range got {
		if strings.Contains(s, pw) || !strings.Contains(s, "DB_PASSWORD=********") {
			t.Errorf("place %d: %q", i, s)
		}
	}
	if after := vulnerability.SASTSnippetHash(sastInput("asset", f, 0)); after != before {
		t.Fatalf("masking re-keyed the finding: %s -> %s", before, after)
	}
}
