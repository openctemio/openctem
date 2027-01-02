package scope

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A large run keeps true counts and bounded names, and says it was cut.
func TestRunDecisionsBounds(t *testing.T) {
	b := NewDecisionBuilder()
	name := func(p string, i int) string { return fmt.Sprintf("%s-%d.example.com", p, i) }
	for i := range 24000 {
		rule := fmt.Sprintf("rule-%d", i%3)
		b.Rule(DecisionRule{ID: rule, Pattern: "*.example.com"})
		b.Add(DecisionInScopeEntry, "", rule, 1, name("in", i))
	}
	for i := range 900 {
		b.Add(DecisionRefused, "out_of_scope", "", 1, name("out", i))
	}
	b.Add(DecisionExcluded, "excluded", "", 100, "one.example.com", strings.Repeat("x", MaxDecisionNameBytes+1))
	d := b.Build()

	total, names := 0, 0
	for _, g := range d.Groups {
		total += g.Count
		names += len(g.Names)
		if g.Cut != (len(g.Names) < g.Count) {
			t.Fatalf("cut flag of %s: %d of %d", g.Decision, len(g.Names), g.Count)
		}
		if g.Decision == DecisionRefused && len(g.Names) != MaxDecisionExceptionNames {
			t.Fatalf("an exception group names %d", len(g.Names))
		}
		if g.Decision == DecisionExcluded && len(g.Names) != 1 {
			t.Fatalf("an over-long name must be left out: %d", len(g.Names))
		}
	}
	if d.Targets != 25000 || total != 25000 || !d.Cut || names > MaxDecisionNames {
		t.Fatalf("targets %d total %d names %d cut %v", d.Targets, total, names, d.Cut)
	}
	body, err := json.Marshal(d)
	if err != nil || len(body) > 300_000 {
		t.Fatalf("record size %d %v", len(body), err)
	}
}

// More rules than the group bound: the smallest are folded, nothing is lost.
func TestRunDecisionsManyRules(t *testing.T) {
	b := NewDecisionBuilder()
	for i := range 1500 {
		id := fmt.Sprintf("r%d", i)
		b.Rule(DecisionRule{ID: id})
		b.Add(DecisionInScopeEntry, "", id, 1, id+".example.com")
	}
	d := b.Build()
	total := 0
	for _, g := range d.Groups {
		total += g.Count
	}
	if len(d.Groups) > MaxDecisionGroups || total != 1500 || d.Targets != 1500 || !d.Cut || len(d.Rules) > MaxDecisionGroups {
		t.Fatalf("groups %d total %d rules %d cut %v", len(d.Groups), total, len(d.Rules), d.Cut)
	}
}

// A small run names every target and is not cut.
func TestRunDecisionsSmall(t *testing.T) {
	b := NewDecisionBuilder()
	b.Add(DecisionInScopeEntry, "", "a", 1, "a.example.com")
	b.Add(DecisionUndecided, "wildcard_only", "", 1, "b.example.com")
	d := b.Build()
	if d.Cut || d.Targets != 2 || len(d.Groups) != 2 || d.Groups[0].Decision != DecisionUndecided {
		t.Fatalf("%+v", d)
	}
}
