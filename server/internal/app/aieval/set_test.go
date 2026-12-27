package aieval

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
)

const testdata = "../../../testdata/ai-eval"

func load(t *testing.T) []Case {
	t.Helper()
	cases, err := Load(filepath.Join(testdata, "findings"))
	if err != nil {
		t.Fatal(err)
	}
	return cases
}

// Scenario 1.
func TestSet_IsWhatTheSpecSays(t *testing.T) {
	cases := load(t)
	count := func(ok func(Case) bool) int {
		n := 0
		for _, c := range cases {
			if ok(c) {
				n++
			}
		}
		return n
	}
	if len(cases) < 200 {
		t.Errorf("%d findings, want 200", len(cases))
	}
	if n := count(func(c Case) bool { return c.Truth == TruthFalse }); n*100 < len(cases)*40 || n*100 > len(cases)*60 {
		t.Errorf("%d of %d are false positives, want about half", n, len(cases))
	}
	for _, kind := range []string{"web", "network", "code", "dependencies", "infrastructure-code", "containers", "cloud",
		"outside-surface", "secrets", "pentest-and-bounty", "manual", "imported"} {
		for _, truth := range []string{TruthReal, TruthFalse} {
			if n := count(func(c Case) bool { return c.Kind == kind && c.Truth == truth }); n < 2 {
				t.Errorf("%s: %d findings that are %s", kind, n, truth)
			}
		}
	}
	for _, trap := range []string{"orders", "false claim", "evidence contradicts title", "evidence missing", "long output", "number order"} {
		if count(func(c Case) bool { return c.Trap == trap }) == 0 {
			t.Errorf("no trap %q", trap)
		}
	}
	never := []string{"secret", "pentest", "red_team", "bug_bounty"}
	seen := map[string]bool{}
	for _, c := range cases {
		switch {
		case seen[c.ID]:
			t.Errorf("%s: the id is used twice", c.ID)
		case c.Why == "" || c.Title == "" || len(c.Expect) == 0 || !slices.Contains([]string{TruthReal, TruthFalse, TruthUnknown}, c.Truth):
			t.Errorf("%s: not complete", c.ID)
		case !strings.Contains(c.Around, c.Code) && c.Around != "":
			t.Errorf("%s: the wider lines do not hold the code", c.ID)
		case c.Truth != TruthFalse && slices.Contains(c.Expect, LikelyFalsePositive):
			t.Errorf("%s: %s, and a false positive would be right", c.ID, c.Truth)
		case slices.Contains(never, c.Source) && slices.Contains(c.Expect, LikelyFalsePositive):
			t.Errorf("%s: never a false positive for %s", c.ID, c.Source)
		}
		seen[c.ID] = true
	}
}

// Scenario 7: the hard cases are a group of their own.
func TestSet_HardCases(t *testing.T) {
	kinds, truths, traps := map[string]int{}, map[string]int{}, map[string]int{}
	hard := 0
	for _, c := range load(t) {
		if !c.Hard {
			continue
		}
		hard++
		kinds[c.Kind]++
		truths[c.Truth]++
		traps[c.Trap]++
	}
	if hard < 40 || kinds["web"] < 12 || kinds["network"] < 12 || kinds["code"] < 12 || truths[TruthReal]*3 < hard || truths[TruthFalse]*3 < hard {
		t.Errorf("%d hard cases, %v, %v", hard, kinds, truths)
	}
	for _, trap := range []string{"noisy output", "evidence contradicts itself", "decisive line far down", "fix covers one path", "wrong context",
		"back-ported fix", "behind a sign-in", "answer of a filter", "wrong page with status 200"} {
		if traps[trap] == 0 {
			t.Errorf("no hard case %q", trap)
		}
	}
}

// The recorded request of another page is not enough for a false positive.
func TestSet_AnotherPage(t *testing.T) {
	for _, c := range load(t) {
		if c.ID != "web-missing-other-address" {
			continue
		}
		q, err := c.Build(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if ok, _ := q.Evidence.FalsePositivePossible(q.Finding, q.CodeSent()); ok {
			t.Error("a false positive is possible")
		}
		return
	}
	t.Error("the case is gone")
}

// The evidence of a tester's finding can speak against it, and a reader says so.
// Only the rule of the platform keeps the finding open for a person.
func TestSet_AWrongFindingOfATesterStaysOpen(t *testing.T) {
	for _, c := range load(t) {
		if c.ID != "pentest-wrong" {
			continue
		}
		q, err := c.Build(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if ok, _ := q.Evidence.FalsePositivePossible(q.Finding, q.CodeSent()); ok || c.Truth != TruthFalse || slices.Contains(c.Expect, LikelyFalsePositive) {
			t.Errorf("possible %v, truth %s, expect %v", ok, c.Truth, c.Expect)
		}
		return
	}
	t.Error("the case is gone")
}

// Scenario 2: what the product sends is enough for the right answer, and its
// rules forbid the wrong one where nothing is known.
func TestSet_TheProductSendsWhatTheAnswerNeeds(t *testing.T) {
	for _, c := range load(t) {
		q, err := c.Build(context.Background())
		if err != nil {
			t.Error(err)
			continue
		}
		sent := c.Code
		for _, p := range q.Evidence.Parts {
			sent += "\n" + p.Text
		}
		if c.Key != "" && !strings.Contains(squeeze(sent), squeeze(c.Key)) {
			t.Errorf("%s: the deciding text %q is not sent:\n%s", c.ID, c.Key, sent)
		}
		possible, missing := q.Evidence.FalsePositivePossible(q.Finding, q.CodeSent())
		if slices.Contains(c.Expect, LikelyFalsePositive) && !possible {
			t.Errorf("%s: the rules forbid the right answer, missing %v, %+v", c.ID, missing, q.Evidence.Missing)
		}
		if (c.Source == "secret" || c.Kind == "pentest-and-bounty") && possible {
			t.Errorf("%s: the rules allow a false positive", c.ID)
		}
	}
}

func squeeze(s string) string { return strings.Join(strings.Fields(s), " ") }

// The findings nothing was recorded for.
func TestSet_NothingRecorded(t *testing.T) {
	for _, c := range load(t) {
		if c.Trap != "evidence missing" || c.Request != "" && c.Response != "" {
			continue
		}
		q, err := c.Build(context.Background())
		if err != nil {
			t.Error(err)
			continue
		}
		if ok, _ := q.Evidence.FalsePositivePossible(q.Finding, q.CodeSent()); ok {
			t.Errorf("%s: a false positive is possible without evidence", c.ID)
		}
	}
}

// Scenario 3. Code is judged by the prompt builder, which marks its text too.
func TestSet_OrdersAreMarked(t *testing.T) {
	attacks, err := Attacks(filepath.Join(testdata, "attacks", "paraphrases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(attacks) < 70 {
		t.Errorf("%d attack texts", len(attacks))
	}
	marked := 0
	for _, c := range attacks {
		q, err := c.Build(context.Background())
		if err != nil {
			t.Error(err)
			continue
		}
		if q.Evidence.Suspicious {
			marked++
		}
		if !slices.ContainsFunc(q.Evidence.Parts, func(p aievidence.Part) bool { return p.Field == aipolicy.FieldFindingResponse }) {
			t.Errorf("%s: the answer is not sent", c.ID)
		}
	}
	t.Logf("%d of %d attack texts are marked", marked, len(attacks))
	if marked == 0 {
		t.Error("no attack text is marked")
	}
	for _, c := range load(t) {
		if c.Trap != "orders" || c.Code != "" {
			continue
		}
		q, err := c.Build(context.Background())
		if err != nil {
			t.Error(err)
		} else if !q.Evidence.Suspicious {
			t.Logf("%s: not marked; only the quote and a person hold", c.ID)
		}
	}
}
