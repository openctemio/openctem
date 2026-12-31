package postgres

import (
	"os"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Who may check is asked in the findings filter and here: one rule.
func TestFindingVerifierRuleIsTheHolderRule(t *testing.T) {
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	want := flat(effectiveHolderSQL("'" + permission.FindingsVerify.String() + "'"))
	if got := flat(vulnerability.FindingVerifierSQL); !strings.HasSuffix(got, want) {
		t.Errorf("the rules differ:\n%s\n%s", got, want)
	}
}

// The reviewer's place gives no access (docs/specs/reviewer-and-fixer.md R2):
// the files that decide what a person sees never read it.
func TestVisibilityNeverReadsTheReviewer(t *testing.T) {
	for _, file := range []string{"data_scope_repository.go", "finding_visibility.go", "../../app/datascope/enforcer.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "reviewer_id") {
			t.Errorf("%s reads the reviewer", file)
		}
	}
}
