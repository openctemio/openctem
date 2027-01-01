package ingest

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Code beside a secret of the same report is masked before it is stored, and
// the finding keeps the key the code gave as received.
func TestCode_MaskingKeepsTheFindingKey(t *testing.T) {
	const value = "Winter-Rain-26"
	line := `client.login("svc_report", "` + value + `")`
	rep := &ctis.Report{Tool: &ctis.Tool{Name: "semgrep"}, Findings: []ctis.Finding{
		{Type: ctis.FindingTypeWeakness, RuleID: "r", AssetRef: "a",
			Location: &ctis.FindingLocation{Path: "app/sync.py", StartLine: 7, Snippet: line, ContextSnippet: line, ContextStartLine: 7}},
		{Type: ctis.FindingTypeSecret, RuleID: "s", AssetRef: "a",
			Location: &ctis.FindingLocation{Path: "app/sync.py", StartLine: 7, EndLine: 7, Snippet: `"********"`}},
	}}
	before := vulnerability.SASTSnippetHash(sastInput("asset", &rep.Findings[0], 0))
	redactReportSecrets(rep)
	f := &rep.Findings[0]
	if strings.Contains(f.Location.Snippet, value) || strings.Contains(f.Location.ContextSnippet, value) {
		t.Errorf("the value is kept: %q %q", f.Location.Snippet, f.Location.ContextSnippet)
	}
	if after := vulnerability.SASTSnippetHash(sastInput("asset", f, 0)); after != before {
		t.Fatalf("masking re-keyed the finding: %s -> %s", before, after)
	}
}
