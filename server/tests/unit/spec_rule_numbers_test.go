package unit

import (
	"os"
	"regexp"
	"testing"
)

// Rules of docs/specs/ai-acts.md are cited by number, in other rules, tests and
// documents. Two changes written side by side can each take the next free
// number; the second one to merge then fails here and takes another.
func TestAIActsRuleNumbersAreUnique(t *testing.T) {
	spec, err := os.ReadFile("../../docs/specs/ai-acts.md")
	if err != nil {
		t.Fatal(err)
	}
	rules := regexp.MustCompile(`(?m)^- \*\*(R\d+[a-z]?)\.\*\*`).FindAllStringSubmatch(string(spec), -1)
	if len(rules) == 0 {
		t.Fatal("no rule found")
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if seen[r[1]] {
			t.Errorf("rule %s is defined twice; give the newer one a free number", r[1])
		}
		seen[r[1]] = true
	}
}
