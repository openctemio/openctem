package taggov

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tag"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

var (
	reqApproval = Requirement{Rule: RuleScanApproval, AdminOnly: true}
	reqScope    = Requirement{Rule: RuleAccessScope, Permission: "team:groups:write"}
)

func TestSetRequirements(t *testing.T) {
	s := NewSet([]Ref{{Tag: "Production", Req: reqApproval}, {Tag: "env:prod", Req: reqScope}, {Tag: " ", Req: reqScope}})
	if !s.Protected("production") || !s.Protected("PRODUCTION") {
		t.Error("an exact governing tag is protected without case")
	}
	if s.Protected("prod") {
		t.Error("a different tag is not protected")
	}
	if !s.Protected("env:staging") {
		t.Error("a governing key:value tag governs its whole key")
	}
	if s.Protected("envx:prod") || s.Protected("team:payments") {
		t.Error("another key is not protected")
	}
}

func TestChangesAndAllowed(t *testing.T) {
	s := NewSet([]Ref{{Tag: "production", Req: reqApproval}, {Tag: "team:pay", Req: reqScope}})
	added, removed := Diff([]string{"production", "x"}, []string{"x", "team:pay", "y"})
	ch := s.Changes(added, removed)
	if len(ch) != 2 {
		t.Fatalf("removing production and adding team:pay are governed: %+v", ch)
	}
	none := func(string) bool { return false }
	groups := func(p string) bool { return p == "team:groups:write" }
	if Allowed(ch, none, false) {
		t.Error("assets:write alone must not change a governing tag")
	}
	if Allowed(ch, groups, false) {
		t.Error("the approval rule tag needs an administrator")
	}
	if !Allowed(ch, groups, true) {
		t.Error("an administrator holding the permission may")
	}
	if !Allowed(s.Changes([]string{"free"}, nil), none, false) {
		t.Error("an ungoverned tag needs nothing more")
	}
}

type src struct {
	refs  []Ref
	err   error
	calls *int
}

func (s src) Refs(context.Context, shared.ID) ([]Ref, error) {
	*s.calls++
	return s.refs, s.err
}

func TestGovernorCachesPerTenantAndFailsClosed(t *testing.T) {
	calls := 0
	g := NewGovernor(time.Minute, src{refs: []Ref{{Tag: "a", Req: reqScope}}, calls: &calls})
	t1, t2 := shared.NewID(), shared.NewID()
	for i := 0; i < 3; i++ {
		if s, err := g.For(context.Background(), t1); err != nil || !s.Protected("a") {
			t.Fatal("tenant 1 set", err)
		}
	}
	if calls != 1 {
		t.Errorf("cached: calls=%d", calls)
	}
	g.For(context.Background(), t2)
	if calls != 2 {
		t.Error("the cache is per tenant")
	}
	g.Invalidate(t1)
	g.For(context.Background(), t1)
	if calls != 3 {
		t.Error("invalidate refreshes")
	}

	boom := errors.New("db down")
	bad := NewGovernor(time.Minute, src{err: boom, calls: &calls})
	s, err := bad.For(context.Background(), t1)
	allow := ImportAllow(s, err)
	if r, ok := allow("harmless"); ok || r != tag.ReasonProtected {
		t.Error("an import fails closed when the governing set is unknown")
	}
}

func TestImportAllowDropsGoverningTags(t *testing.T) {
	s := NewSet([]Ref{{Tag: "env:prod", Req: reqScope}, {Tag: "production", Req: reqApproval}})
	in := []string{"env:prod", "env:dev", "Production", "team:ok", "free"}
	kept, dropped := tag.FilterImport(in, ImportAllow(s, nil))
	if len(kept) != 2 || kept[0] != "team:ok" || kept[1] != "free" || dropped[tag.ReasonProtected] != 3 {
		t.Fatalf("kept %v dropped %v", kept, dropped)
	}
}

type fakeAC struct {
	scope  []*accesscontrol.ScopeRule
	assign []*accesscontrol.AssignmentRule
}

func (f fakeAC) ListActiveScopeRulesByTenant(context.Context, shared.ID) ([]*accesscontrol.ScopeRule, error) {
	return f.scope, nil
}
func (f fakeAC) ListActiveRulesByPriority(context.Context, shared.ID) ([]*accesscontrol.AssignmentRule, error) {
	return f.assign, nil
}

type fakeSettings struct {
	st *tenant.ScanGovernanceSettings
}

func (f fakeSettings) GetScanGovernanceSettings(context.Context, string) (*tenant.ScanGovernanceSettings, error) {
	return f.st, nil
}

// Every kind of rule that reads an asset tag feeds the governing set with
// the permission that edits that kind of rule.
func TestSourcesCoverEveryRuleKind(t *testing.T) {
	tid, gid := shared.NewID(), shared.NewID()
	ar, err := accesscontrol.NewAssignmentRule(tid, "r", accesscontrol.AssignmentConditions{AssetTags: []string{"team:routing"}}, gid, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tagRule := accesscontrol.ReconstituteScopeRule(shared.NewID(), tid, gid, "s", "", accesscontrol.ScopeRuleTagMatch,
		[]string{"team:access"}, accesscontrol.MatchLogicAny, nil, accesscontrol.OwnershipSecondary, 10, true, now, now, nil)
	groupRule := accesscontrol.ReconstituteScopeRule(shared.NewID(), tid, gid, "g", "", accesscontrol.ScopeRuleAssetGroupMatch,
		nil, accesscontrol.MatchLogicAny, []shared.ID{shared.NewID()}, accesscontrol.OwnershipSecondary, 10, true, now, now, nil)
	st := &tenant.ScanGovernanceSettings{Rules: []scangov.Rule{
		{Name: "on", Enabled: true, Conditions: scangov.Conditions{AssetTags: []string{"production"}}},
		{Name: "off", Enabled: false, Conditions: scangov.Conditions{AssetTags: []string{"disabled-rule-tag"}}},
	}}
	ac := fakeAC{scope: []*accesscontrol.ScopeRule{tagRule, groupRule}, assign: []*accesscontrol.AssignmentRule{ar}}
	g := NewGovernor(time.Minute, ScopeRuleSource(ac), AssignmentRuleSource(ac), ApprovalRuleSource(fakeSettings{st}))
	set, err := g.For(context.Background(), tid)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Requirement{
		"team:access":  {Rule: RuleAccessScope, Permission: "team:groups:write"},
		"team:routing": {Rule: RuleAssignmentRule, Permission: "team:assignment_rules:write"},
		"production":   {Rule: RuleScanApproval, AdminOnly: true},
	}
	for tg, r := range want {
		got := set.exact[tg]
		if len(got) != 1 || got[0] != r {
			t.Errorf("%s: got %+v want %+v", tg, got, r)
		}
	}
	if set.Protected("disabled-rule-tag") {
		t.Error("a disabled rule governs nothing")
	}
}

// A change of case is a remove plus an add: "Env:Prod" for "env:prod" is not
// "no change" (a rule matches the exact string), so it is checked like any
// other change of a governing tag.
func TestDiffIsExact(t *testing.T) {
	added, removed := Diff([]string{"env:prod", "keep"}, []string{"Env:Prod", "keep"})
	if len(added) != 1 || added[0] != "Env:Prod" || len(removed) != 1 || removed[0] != "env:prod" {
		t.Fatalf("added %v removed %v", added, removed)
	}
	if a, r := Diff([]string{"a", "b"}, []string{"b", "a"}); len(a)+len(r) != 0 {
		t.Fatalf("order is not a change: %v %v", a, r)
	}
}

type fakeGroupRules struct {
	rules []assetgroup.UsedRule
	err   error
}

func (f fakeGroupRules) ListUsedRules(context.Context, shared.ID) ([]assetgroup.UsedRule, error) {
	return f.rules, f.err
}

// A tag read by the rule of a group that a scan or a team uses is governing:
// someone with assets:write alone cannot add it (the asset would join the
// group, and so the team's view or the scan's targets), an import cannot set
// it, and a team-used group also needs the team access permission. Exclude
// tags count too: removing one brings the asset in.
func TestAssetGroupRuleSource(t *testing.T) {
	rule := func(tags, excl []string) *assetgroup.Rule {
		return &assetgroup.Rule{Version: 1, Filter: assetgroup.RuleFilter{Tags: tags, ExcludeTags: excl}}
	}
	src := AssetGroupRuleSource(fakeGroupRules{rules: []assetgroup.UsedRule{
		{GroupID: shared.NewID(), Rule: rule([]string{"env:prod"}, []string{"decom"}), ScanUse: true},
		{GroupID: shared.NewID(), Rule: rule([]string{"team-a"}, nil), TeamUse: true},
		{GroupID: shared.NewID(), Rule: rule([]string{"unused"}, nil)},
	}})
	g := NewGovernor(time.Minute, src)
	set, err := g.For(context.Background(), shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	assetWriter := func(p string) bool { return p == "assets:write" }
	groupEditor := func(p string) bool { return p == "assets:write" || p == "assets:groups:write" }
	both := func(p string) bool { return groupEditor(p) || p == "team:groups:write" }

	for _, tc := range []struct {
		tag       string
		has       func(string) bool
		protected bool
		allowed   bool
	}{
		{"env:prod", assetWriter, true, false},
		{"env:staging", assetWriter, true, false}, // the key is governed
		{"env:prod", groupEditor, true, true},
		{"decom", assetWriter, true, false},
		{"team-a", groupEditor, true, false},
		{"team-a", both, true, true},
		{"unused", assetWriter, false, true},
	} {
		if got := set.Protected(tc.tag); got != tc.protected {
			t.Errorf("%s protected = %v, want %v", tc.tag, got, tc.protected)
		}
		ch := set.Changes([]string{tc.tag}, nil)
		if got := Allowed(ch, tc.has, false); got != tc.allowed {
			t.Errorf("%s allowed = %v, want %v", tc.tag, got, tc.allowed)
		}
	}
	if _, ok := ImportAllow(set, nil)("env:prod"); ok {
		t.Error("an import set a governed group-rule tag")
	}
	// A read error fails closed.
	if _, err := NewGovernor(time.Minute, AssetGroupRuleSource(fakeGroupRules{err: errors.New("down")})).For(context.Background(), shared.NewID()); err == nil {
		t.Error("a read error was ignored")
	}
}

type fakeSelections []*assetselection.Selection

func (f fakeSelections) ListSelections(context.Context, shared.ID) ([]*assetselection.Selection, error) {
	return f, nil
}

// An import adds a tag that only the rules of scans include, never one they
// exclude; another rule that reads the tag, or another value of its key, keeps
// it closed. People need scans:write either way.
func TestScanSelectionSource_Imports(t *testing.T) {
	rule := func(raw string) *assetselection.Selection {
		s, err := assetlist.ParseSelection([]byte(raw), assetselection.PurposeScan)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	except := rule(`{"v":1,"filter":{"all":[{"field":"tag","op":"in","value":["env:prod"]},{"not":{"field":"tag","op":"in","value":["env:dev","retired"]}}]}}`)
	access := FuncSource(func(context.Context, shared.ID) ([]Ref, error) {
		return []Ref{{Tag: "env:prod", Req: Requirement{Rule: RuleAccessScope, Permission: "team:groups:write"}}}, nil
	})
	for name, c := range map[string]struct {
		sources []Source
		open    map[string]bool
	}{
		"scan rule":          {[]Source{ScanSelectionSource(fakeSelections{except})}, map[string]bool{"env:prod": true, "Env:Dev": false, "retired": false, "env:test": true, "free": true}},
		"and a team rule":    {[]Source{access, ScanSelectionSource(fakeSelections{except})}, map[string]bool{"env:prod": false, "env:test": false, "free": true}},
		"included elsewhere": {[]Source{ScanSelectionSource(fakeSelections{except, rule(`{"v":1,"filter":{"field":"tag","op":"in","value":["retired"]}}`)})}, map[string]bool{"retired": false}},
	} {
		set, err := NewGovernor(time.Minute, c.sources...).For(context.Background(), shared.NewID())
		if err != nil {
			t.Fatal(err)
		}
		for tg, open := range c.open {
			if _, ok := ImportAllow(set, nil)(tg); ok != open {
				t.Errorf("%s: an import may set %s = %v, want %v", name, tg, ok, open)
			}
		}
		if reqs := set.Requirements("retired"); len(reqs) != 1 || reqs[0].Permission != "scans:write" {
			t.Errorf("%s: a person needs %v", name, reqs)
		}
	}
	if _, ok := ImportAllow(Set{}, context.Canceled)("free"); ok {
		t.Error("an import sets tags although the rules could not be read")
	}
}
