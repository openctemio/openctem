package ticketing

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Text that arrives in a finding is never read as a placeholder by the
// issue's layout.
func TestIssue_ValuesAreNotTemplates(t *testing.T) {
	for _, s := range []string{"{{ finding.url }}", "{{.trigger.x}}", "{severity}", "${HOME}", "<%= 7*7 %>", "#{7*7}", "%s %d"} {
		f := newTestFinding(t, vulnerability.FindingSourceDAST)
		f.SetTitle("A " + s)
		f.SetDescription("B " + s)
		if got := issueTitle(f, "shop.example.test"); !strings.Contains(got, "A "+s) {
			t.Errorf("title: %q came out as %q", s, got)
		}
		if got := buildIssueBody(f, DataFlowSection{}); !strings.Contains(got, "B "+s) {
			t.Errorf("body: %q came out as %q", s, got)
		}
	}
}
