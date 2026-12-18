package rulesuggest

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/licensepolicy"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type fakeStore struct {
	tags      []Count
	jewels    int
	high      int
	licenses  []LicenseCount
	groups    []NamedCount
	groupName string
	calls     int
	scopes    []*shared.DataScope
}

func (f *fakeStore) TagCounts(_ context.Context, _ shared.ID, scope *shared.DataScope, only []string, _ int) ([]Count, error) {
	f.calls++
	f.scopes = append(f.scopes, scope)
	if len(only) == 0 {
		return f.tags, nil
	}
	var out []Count
	for _, t := range f.tags {
		for _, o := range only {
			if t.Value == o {
				out = append(out, t)
			}
		}
	}
	return out, nil
}

func (f *fakeStore) CrownJewelCount(context.Context, shared.ID, *shared.DataScope) (int, error) {
	f.calls++
	return f.jewels, nil
}

func (f *fakeStore) CriticalityCount(context.Context, shared.ID, *shared.DataScope, []string) (int, error) {
	f.calls++
	return f.high, nil
}

func (f *fakeStore) LicenseCounts(context.Context, shared.ID, *shared.DataScope, int) ([]LicenseCount, error) {
	f.calls++
	return f.licenses, nil
}

func (f *fakeStore) AssetGroupCounts(context.Context, shared.ID, *shared.DataScope, int) ([]NamedCount, error) {
	f.calls++
	return f.groups, nil
}

func (f *fakeStore) GroupName(context.Context, shared.ID, shared.ID) (string, error) {
	if f.groupName == "" {
		return "", shared.ErrNotFound
	}
	return f.groupName, nil
}

type fakeSettings struct {
	scan    []scangov.Rule
	license licensepolicy.Policy
}

func (f *fakeSettings) GetScanGovernanceSettings(context.Context, string) (*tenant.ScanGovernanceSettings, error) {
	return &tenant.ScanGovernanceSettings{Rules: f.scan}, nil
}

func (f *fakeSettings) GetLicensePolicySettings(context.Context, string) (*licensepolicy.Policy, error) {
	p := f.license
	return &p, nil
}

type fakeGroupRules struct{ rules []*accesscontrol.ScopeRule }

func (f *fakeGroupRules) ListScopeRules(context.Context, shared.ID, shared.ID, accesscontrol.ScopeRuleFilter) ([]*accesscontrol.ScopeRule, error) {
	return f.rules, nil
}

func ids(r *Result) []string {
	out := make([]string, 0, len(r.Suggestions))
	for _, s := range r.Suggestions {
		out = append(out, s.ID)
	}
	return out
}

func has(r *Result, id string) *Suggestion {
	for i := range r.Suggestions {
		if r.Suggestions[i].ID == id {
			return &r.Suggestions[i]
		}
	}
	return nil
}

func TestScanApproval_DataFirstEveryOneTightens(t *testing.T) {
	store := &fakeStore{tags: []Count{{"prod", 12}, {"web", 40}}, jewels: 3}
	svc := NewService(store, &fakeSettings{}, &fakeGroupRules{})
	res, err := svc.Suggest(context.Background(), shared.NewID(), Request{Kind: KindScanApproval, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Suggestions) == 0 || res.Suggestions[0].ID != "data.tag.prod" {
		t.Fatalf("want the prod tag first, got %v", ids(res))
	}
	if has(res, "data.tag.web") != nil {
		t.Fatal("an ordinary tag is not a scan approval suggestion")
	}
	if s := has(res, "data.crownJewels"); s == nil || s.Params["count"] != "3" {
		t.Fatalf("crown jewels from data: %+v", s)
	}
	if has(res, "data.highCriticality") != nil {
		t.Fatal("no high-criticality asset: no data suggestion")
	}
	for _, s := range res.Suggestions {
		if !s.Tighten {
			t.Fatalf("%s: every approval rule holds scans, so it is marked tighten", s.ID)
		}
		r, ok := s.Rule.(scangov.Rule)
		if !ok || !r.Enabled || r.Requirement.Approvals < 1 || r.ID != "" {
			t.Fatalf("%s: rule must be a complete new rule: %+v", s.ID, s.Rule)
		}
	}
	if len(res.Suggestions) > MaxSuggestions {
		t.Fatalf("capped at %d, got %d", MaxSuggestions, len(res.Suggestions))
	}
}

func TestScanApproval_ExistingRuleCoversSuggestion(t *testing.T) {
	existing := scangov.Preset(scangov.PresetLight) // intrusive scans
	existing = append(existing, scangov.Rule{Name: "all crown jewels", Enabled: true,
		Conditions: scangov.Conditions{CrownJewel: true}, Requirement: scangov.Requirement{Approvals: 1}})
	store := &fakeStore{jewels: 5}
	res, err := NewService(store, &fakeSettings{scan: existing}, &fakeGroupRules{}).
		Suggest(context.Background(), shared.NewID(), Request{Kind: KindScanApproval, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"template.intrusive", "template.crownJewels", "data.crownJewels"} {
		if has(res, id) != nil {
			t.Fatalf("%s is covered by an existing rule: %v", id, ids(res))
		}
	}
	if has(res, "template.wide") == nil {
		t.Fatalf("uncovered template missing: %v", ids(res))
	}
}

func TestScanApproval_NarrowRuleDoesNotCover(t *testing.T) {
	narrow := []scangov.Rule{{Name: "intrusive from CI", Enabled: true,
		Conditions:  scangov.Conditions{MinIntensity: "intrusive", Origins: []string{"ci"}},
		Requirement: scangov.Requirement{Approvals: 1}}}
	res, err := NewService(&fakeStore{}, &fakeSettings{scan: narrow}, &fakeGroupRules{}).
		Suggest(context.Background(), shared.NewID(), Request{Kind: KindScanApproval})
	if err != nil {
		t.Fatal(err)
	}
	if has(res, "template.intrusive") == nil {
		t.Fatal("a rule limited to CI scans does not cover every intrusive scan")
	}
}

func TestWithoutData_TemplatesOnlyAndNoStoreRead(t *testing.T) {
	for _, kind := range []Kind{KindScanApproval, KindLicensePolicy} {
		store := &fakeStore{tags: []Count{{"prod", 1}}, jewels: 1, licenses: []LicenseCount{{"GPL-3.0", "copyleft", 2}}}
		res, err := NewService(store, &fakeSettings{}, &fakeGroupRules{}).
			Suggest(context.Background(), shared.NewID(), Request{Kind: kind})
		if err != nil {
			t.Fatal(err)
		}
		if store.calls != 0 {
			t.Fatalf("%s: data read without a resolved scope", kind)
		}
		for _, s := range res.Suggestions {
			if s.Source != SourceTemplate {
				t.Fatalf("%s: %s is not a template", kind, s.ID)
			}
		}
	}
}

func TestDataReadsCarryTheCallersScope(t *testing.T) {
	scope := &shared.DataScope{TenantID: shared.NewID(), UserID: shared.NewID()}
	store := &fakeStore{}
	if _, err := NewService(store, &fakeSettings{}, &fakeGroupRules{}).
		Suggest(context.Background(), scope.TenantID, Request{Kind: KindScanApproval, Scope: scope, WithData: true}); err != nil {
		t.Fatal(err)
	}
	if len(store.scopes) == 0 || store.scopes[0] != scope {
		t.Fatal("tag counts must be read within the caller's data scope")
	}
}

func TestLicensePolicy_FromPackagesAndTemplates(t *testing.T) {
	store := &fakeStore{licenses: []LicenseCount{
		{"MIT", "permissive", 300}, {"GPL-3.0-only", "copyleft", 4}, {"MPL-2.0", "weak_copyleft", 2}, {"Foo-1", "", 1},
	}}
	settings := &fakeSettings{license: licensepolicy.Policy{Rules: []licensepolicy.Rule{
		{Match: "category:weak_copyleft", Action: licensepolicy.ActionReview},
	}}}
	res, err := NewService(store, settings, &fakeGroupRules{}).
		Suggest(context.Background(), shared.NewID(), Request{Kind: KindLicensePolicy, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Suggestions[0].ID != "data.license.gpl-3.0-only" {
		t.Fatalf("want the copyleft license found first, got %v", ids(res))
	}
	for _, gone := range []string{"data.license.mit", "data.license.mpl-2.0", "data.license.foo-1", "template.reviewWeakCopyleft"} {
		if has(res, gone) != nil {
			t.Fatalf("%s must not be suggested: %v", gone, ids(res))
		}
	}
	for _, s := range res.Suggestions {
		r := s.Rule.(licensepolicy.Rule)
		if r.Action == licensepolicy.ActionAllow {
			t.Fatalf("%s: never suggest an allow rule (it would loosen the policy)", s.ID)
		}
		if s.Tighten != (r.Action == licensepolicy.ActionDeny) {
			t.Fatalf("%s: only deny rules tighten", s.ID)
		}
		if (&licensepolicy.Policy{Rules: []licensepolicy.Rule{r}}).Normalize() != nil {
			t.Fatalf("%s: suggested rule does not validate: %+v", s.ID, r)
		}
	}
}

func TestGroupScope_TeamTagFirstAndExistingSkipped(t *testing.T) {
	gid := shared.NewID()
	tid := shared.NewID()
	rule, err := accesscontrol.NewScopeRule(tid, gid, "web", accesscontrol.ScopeRuleTagMatch, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rule.SetMatchTags([]string{"web"}, accesscontrol.MatchLogicAny); err != nil {
		t.Fatal(err)
	}
	store := &fakeStore{groupName: "Payments Team",
		tags:   []Count{{"web", 40}, {"linux", 20}, {"payments-team", 3}},
		groups: []NamedCount{{ID: shared.NewID().String(), Name: "Card processing", N: 7}}}
	res, err := NewService(store, &fakeSettings{}, &fakeGroupRules{rules: []*accesscontrol.ScopeRule{rule}}).
		Suggest(context.Background(), tid, Request{Kind: KindGroupScope, GroupID: gid, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Suggestions[0].ID != "data.tag.payments-team" || res.Suggestions[0].Text != "groupScope.teamTag" {
		t.Fatalf("the tag naming the team comes first: %v", ids(res))
	}
	if has(res, "data.tag.web") != nil {
		t.Fatal("a tag the team's rules already match is not suggested")
	}
	if has(res, "template.teamTag") != nil {
		t.Fatal("the team-name template repeats the data suggestion")
	}
	var sawGroup bool
	for _, s := range res.Suggestions {
		if s.Source == SourceData && s.Text == "groupScope.assetGroup" {
			sawGroup = true
		}
		if s.Tighten {
			t.Fatalf("%s: a scope rule assigns assets, it does not tighten", s.ID)
		}
	}
	if !sawGroup {
		t.Fatalf("asset group suggestion missing: %v", ids(res))
	}
}

func TestGroupScope_OtherTenantsTeamIsNotFound(t *testing.T) {
	_, err := NewService(&fakeStore{}, &fakeSettings{}, &fakeGroupRules{}).
		Suggest(context.Background(), shared.NewID(), Request{Kind: KindGroupScope, GroupID: shared.NewID(), WithData: true})
	if !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
	_, err = NewService(&fakeStore{}, &fakeSettings{}, &fakeGroupRules{}).
		Suggest(context.Background(), shared.NewID(), Request{Kind: KindGroupScope})
	if !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no team: want validation, got %v", err)
	}
}

func TestUnknownKindAndTenant(t *testing.T) {
	svc := NewService(&fakeStore{}, &fakeSettings{}, &fakeGroupRules{})
	if _, err := svc.Suggest(context.Background(), shared.NewID(), Request{Kind: "nope"}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("unknown kind: %v", err)
	}
	if _, err := svc.Suggest(context.Background(), shared.ID{}, Request{Kind: KindScanApproval}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no tenant: %v", err)
	}
}

func TestTeamTag(t *testing.T) {
	for in, want := range map[string]string{"Payments Team": "payments-team", "  SRE / Ops ": "sre-ops", "!!!": ""} {
		if got := teamTag(in); got != want {
			t.Fatalf("teamTag(%q) = %q, want %q", in, got, want)
		}
	}
}
