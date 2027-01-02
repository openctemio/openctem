package suppression

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestRule_CoversEverything(t *testing.T) {
	asset := shared.NewID()
	for _, tc := range []struct {
		name, ruleID, path, tool string
		asset                    *shared.ID
		refused                  bool
	}{
		{name: "any rule", ruleID: "*", refused: true},
		{name: "any rule of a tool", ruleID: "*", tool: "semgrep", refused: true},
		{name: "any path", path: "**", refused: true},
		{name: "any file in any directory", path: "**/*", refused: true},
		{name: "any path from the root", path: "/**", refused: true},
		{name: "any directory", path: "**/", refused: true},
		{name: "any rule on any path", ruleID: "*", path: "**", refused: true},
		{name: "no criterion", refused: true},
		{name: "a tool only", tool: "semgrep", refused: true},

		{name: "a rule", ruleID: "semgrep.sql-injection"},
		{name: "rules of a family", ruleID: "semgrep.*"},
		{name: "a rule on any path", ruleID: "semgrep.sql-injection", path: "**"},
		{name: "any rule on some paths", ruleID: "*", path: "tests/**"},
		{name: "some paths", path: "tests/**"},
		{name: "a kind of file", path: "**/*.md"},
		{name: "files at the top", path: "*"},
		{name: "files with one ending", path: "*.test.js"},
		{name: "rule IDs with one ending", ruleID: "*.test.js"},
		{name: "one directory", path: "vendor/**"},
		{name: "an asset", asset: &asset},
		{name: "any rule on an asset", ruleID: "*", path: "**", asset: &asset},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewRule(shared.NewID(), "r", SuppressionTypeFalsePositive, shared.NewID())
			if err != nil {
				t.Fatal(err)
			}
			r.SetRuleIDPattern(tc.ruleID)
			r.SetPathPattern(tc.path)
			r.SetToolName(tc.tool)
			r.SetAssetID(tc.asset)
			if err := r.Validate(); (err != nil) != tc.refused || (err != nil && !errors.Is(err, shared.ErrValidation)) {
				t.Errorf("Validate = %v, want refused %v", err, tc.refused)
			}
		})
	}
}

// "*" names no rule, whether or not it fits a finding without a rule ID.
func TestRule_CoversEverything_FindingWithoutRuleID(t *testing.T) {
	needsRuleID := func(r *Rule, f FindingMatch) bool {
		return (r.ruleID == "" || f.RuleID != "") && r.MatchesCriteria(f)
	}
	for ruleID, want := range map[string]bool{"*": true, "semgrep.*": false} {
		if got := (&Rule{ruleID: ruleID}).coversEverything(needsRuleID); got != want {
			t.Errorf("%s: covers everything = %v, want %v", ruleID, got, want)
		}
	}
}
