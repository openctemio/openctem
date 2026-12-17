package rulesuggest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type fakeDecisions struct {
	decided  map[string][]DecidedRule
	notOurs  []NotOursAsset
	priority []PriorityRuleRow
	counts   PriorityCounts
	calls    int
	scopes   []*shared.DataScope
}

func (f *fakeDecisions) DecidedRules(_ context.Context, _ shared.ID, s *shared.DataScope, status string, minDecided, _ int) ([]DecidedRule, error) {
	f.calls++
	f.scopes = append(f.scopes, s)
	if minDecided != MinRepeatedDecisions {
		return nil, errors.New("unexpected minimum")
	}
	return f.decided[status], nil
}

func (f *fakeDecisions) NotOursAssets(_ context.Context, _ shared.ID, s *shared.DataScope, _ int) ([]NotOursAsset, error) {
	f.calls++
	f.scopes = append(f.scopes, s)
	return f.notOurs, nil
}

func (f *fakeDecisions) PriorityRules(context.Context, shared.ID) ([]PriorityRuleRow, error) {
	return f.priority, nil
}

func (f *fakeDecisions) PriorityCounts(_ context.Context, _ shared.ID, s *shared.DataScope) (PriorityCounts, error) {
	f.calls++
	f.scopes = append(f.scopes, s)
	return f.counts, nil
}

type fakeSuppressions struct{ list []*suppression.Rule }

func (f *fakeSuppressions) FindByTenant(context.Context, shared.ID, suppression.RuleFilter) ([]*suppression.Rule, error) {
	return f.list, nil
}

type fakeExclusions struct{ list []*scope.Exclusion }

func (f *fakeExclusions) ListActive(context.Context, shared.ID) ([]*scope.Exclusion, error) {
	return f.list, nil
}

func decisionService(d *fakeDecisions, s *fakeSuppressions, e *fakeExclusions) *Service {
	svc := NewService(&fakeStore{}, &fakeSettings{}, &fakeGroupRules{})
	svc.SetDecisionKinds(d, s, e)
	return svc
}

func suppressionRule(status suppression.RuleStatus, tool, ruleID, path string) *suppression.Rule {
	return suppression.ReconstituteRule(suppression.RuleData{ID: shared.NewID(), ToolName: tool, RuleID: ruleID,
		PathPattern: path, Status: status, SuppressionType: suppression.SuppressionTypeFalsePositive})
}

func TestSuppression_RepeatsDecisionsOnly(t *testing.T) {
	d := &fakeDecisions{decided: map[string][]DecidedRule{
		string(vulnerability.FindingStatusFalsePositive): {
			{Tool: "semgrep", RuleID: "go.weak-hash", Decided: 7, Open: 2},
			{Tool: "semgrep", RuleID: "go.covered", Decided: 5},
			{Tool: "gitleaks", RuleID: "rejected-rule", Decided: 4},
			{Tool: "trivy", RuleID: "path-only", Decided: 3},
		},
		string(vulnerability.FindingStatusAccepted): {{Tool: "nuclei", RuleID: "tls-old", Decided: 3, Open: 1}},
	}}
	existing := &fakeSuppressions{list: []*suppression.Rule{
		suppressionRule(suppression.RuleStatusApproved, "semgrep", "go.cov*", ""),
		suppressionRule(suppression.RuleStatusRejected, "", "rejected-rule", ""),
		// A rule narrowed to a path does not cover every finding of the rule.
		suppressionRule(suppression.RuleStatusPending, "trivy", "path-only", "tests/**"),
	}}
	res, err := decisionService(d, existing, &fakeExclusions{}).Suggest(context.Background(), shared.NewID(),
		Request{Kind: KindSuppression, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(ids(res), ",")
	want := "data.false_positive.semgrep.go.weak-hash,data.false_positive.trivy.path-only,data.accepted_risk.nuclei.tls-old"
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	for _, s := range res.Suggestions {
		if s.Source != SourceData || s.Tighten {
			t.Fatalf("%s: an exception is a data suggestion, never marked tighten", s.ID)
		}
	}
	first := res.Suggestions[0]
	if first.Params["count"] != "7" || first.Params["open"] != "2" {
		t.Fatalf("params: %v", first.Params)
	}
	if r := first.Rule.(SuppressionDraft); r.SuppressionType != "false_positive" || r.ToolName != "semgrep" || r.RuleID != "go.weak-hash" {
		t.Fatalf("draft: %+v", r)
	}
	if r := res.Suggestions[2].Rule.(SuppressionDraft); r.SuppressionType != "accepted_risk" {
		t.Fatalf("accepted findings repeat as accepted risk: %+v", r)
	}
}

func TestSuppression_NoTemplatesWithoutData(t *testing.T) {
	d := &fakeDecisions{decided: map[string][]DecidedRule{"false_positive": {{Tool: "a", RuleID: "b", Decided: 9}}}}
	res, err := decisionService(d, &fakeSuppressions{}, &fakeExclusions{}).Suggest(context.Background(), shared.NewID(),
		Request{Kind: KindSuppression})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Suggestions) != 0 || d.calls != 0 {
		t.Fatalf("without data: %v (reads %d)", ids(res), d.calls)
	}
	if res.Suggestions == nil {
		t.Fatal("an empty list, never null")
	}
}

func TestPriority_P0OnlyDataFirstCovered(t *testing.T) {
	d := &fakeDecisions{
		counts: PriorityCounts{KEVCrownJewel: 3, EPSSCrownJewel: 0},
		priority: []PriorityRuleRow{
			// The same P0 rule (value case aside) covers "KEV on a public asset".
			{Class: "P0", Conditions: []vulnerability.RuleCondition{{Field: "is_in_kev", Operator: "eq", Value: true}, {Field: "asset_exposure", Operator: "eq", Value: "PUBLIC"}}},
			// A P1 rule never covers a P0 suggestion.
			{Class: "P1", Conditions: []vulnerability.RuleCondition{{Field: "is_in_kev", Operator: "eq", Value: true}}},
		},
	}
	res, err := decisionService(d, &fakeSuppressions{}, &fakeExclusions{}).Suggest(context.Background(), shared.NewID(),
		Request{Kind: KindPriority, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(ids(res), ",")
	if got != "data.kevCrownJewel,template.epssCrownJewel" {
		t.Fatalf("got %s", got)
	}
	for _, s := range res.Suggestions {
		if r := s.Rule.(PriorityDraft); r.PriorityClass != "P0" || len(r.Conditions) != 2 {
			t.Fatalf("%s: every suggestion is a P0 rule with two conditions: %+v", s.ID, r)
		}
	}
	if res.Suggestions[0].Params["count"] != "3" {
		t.Fatalf("count: %v", res.Suggestions[0].Params)
	}
}

func TestPriority_TemplatesWithoutData(t *testing.T) {
	d := &fakeDecisions{counts: PriorityCounts{KEVCrownJewel: 9}}
	res, err := decisionService(d, &fakeSuppressions{}, &fakeExclusions{}).Suggest(context.Background(), shared.NewID(),
		Request{Kind: KindPriority})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ids(res), ","); got != "template.kevCrownJewel,template.kevPublic,template.epssCrownJewel" || d.calls != 0 {
		t.Fatalf("got %s (reads %d)", got, d.calls)
	}
}

func TestScopeExclusion_NotOursMinusActive(t *testing.T) {
	now := time.Now()
	active := scope.ReconstituteExclusion(shared.NewID(), shared.NewID(), scope.ExclusionTypeDomain, "*.covered.example.com",
		"r", scope.StatusActive, nil, "admin", &now, "admin", now, now)
	d := &fakeDecisions{notOurs: []NotOursAsset{
		{Name: "partner.example.org", AssetType: "domain"},
		{Name: "a.covered.example.com", AssetType: "subdomain"},
	}}
	sc := &shared.DataScope{UserID: shared.NewID()}
	res, err := decisionService(d, &fakeSuppressions{}, &fakeExclusions{list: []*scope.Exclusion{active}}).
		Suggest(context.Background(), shared.NewID(), Request{Kind: KindScopeExclusion, WithData: true, Scope: sc})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ids(res), ","); got != "data.notOurs.partner.example.org" {
		t.Fatalf("got %s", got)
	}
	if r := res.Suggestions[0].Rule.(ExclusionDraft); r.Kind != "not_ours" || r.Pattern != "partner.example.org" || res.Suggestions[0].Tighten {
		t.Fatalf("draft: %+v", r)
	}
	if len(d.scopes) != 1 || d.scopes[0] != sc {
		t.Fatalf("the read carries the caller's scope: %v", d.scopes)
	}
	// Without data: nothing (no templates for an exclusion).
	res, _ = decisionService(d, &fakeSuppressions{}, &fakeExclusions{}).
		Suggest(context.Background(), shared.NewID(), Request{Kind: KindScopeExclusion})
	if len(res.Suggestions) != 0 {
		t.Fatalf("without data: %v", ids(res))
	}
}

func TestDecisionKinds_NotWiredIsAnError(t *testing.T) {
	svc := NewService(&fakeStore{}, &fakeSettings{}, &fakeGroupRules{})
	for _, k := range []Kind{KindSuppression, KindPriority, KindScopeExclusion} {
		if _, err := svc.Suggest(context.Background(), shared.NewID(), Request{Kind: k}); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("%s: %v", k, err)
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("abé", 3); got != "ab" {
		t.Fatalf("cut inside a rune: %q", got)
	}
	if got := truncate("abc", 5); got != "abc" {
		t.Fatalf("%q", got)
	}
}
