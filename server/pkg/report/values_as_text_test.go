package report

import (
	"html"
	"strings"
	"testing"
	"time"
)

// Text that arrives in a finding is never read by the report's template.
func TestGenerateHTML_ValuesAreNotTemplates(t *testing.T) {
	for _, s := range []string{"{{ finding.url }}", "{{.GeneratedAt}}", "{severity}", "${HOME}", "<%= 7*7 %>", "#{7*7}"} {
		out, err := GenerateHTML(ReportInput{Campaign: CampaignData{Name: "C " + s}, GeneratedAt: time.Unix(0, 0).UTC(),
			Findings: []FindingData{{Title: "T " + s, Severity: "high"}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"C " + s, "T " + s} {
			if !strings.Contains(html.UnescapeString(out), want) {
				t.Errorf("%q is not in the report as text", want)
			}
		}
	}
}
