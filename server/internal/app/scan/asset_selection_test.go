package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// stubSelections answers a rule with members and records who it was asked for.
type stubSelections struct {
	members selectionapp.Members
	err     error
	asked   []shared.ID
}

func (s *stubSelections) ResolveAs(_ context.Context, _, user shared.ID, _ *assetselection.Selection) (selectionapp.Members, error) {
	s.asked = append(s.asked, user)
	return s.members, s.err
}

// stubMarks records "matched nothing".
type stubMarks struct{ empty []bool }

func (m *stubMarks) SetSelectionEmpty(_ context.Context, _, _ shared.ID, empty bool, _ time.Time) error {
	m.empty = append(m.empty, empty)
	return nil
}

type stubActivity struct {
	active bool
	err    error
}

func (a stubActivity) IsActiveTenantMember(context.Context, shared.ID, shared.ID) (bool, error) {
	return a.active, a.err
}

type selectionRun struct {
	t     *testing.T
	svc   *Service
	sel   *stubSelections
	marks *stubMarks
	act   *stubActScope
	sc    *scan.Scan
	owner shared.ID
	ids   map[string]shared.ID
}

func newSelectionRun(t *testing.T, names ...string) *selectionRun {
	t.Helper()
	rule, err := assetlist.ParseSelection([]byte(`{"v":1,"filter":{"field":"tag","op":"in","value":["env:prod"]}}`), assetselection.PurposeScan)
	if err != nil {
		t.Fatal(err)
	}
	r := &selectionRun{t: t, sel: &stubSelections{}, marks: &stubMarks{}, act: &stubActScope{assets: map[shared.ID]bool{}}, owner: shared.NewID(), ids: map[string]shared.ID{}}
	for _, n := range names {
		id := shared.NewID()
		r.ids[n] = id
		r.sel.members.Assets = append(r.sel.members.Assets, &assetgroup.ScanMember{ID: id, Name: n, Type: "domain", Status: "active"})
	}
	r.svc = allowAllChecks(&Service{actScope: r.act, ownerActivity: stubActivity{active: true}, logger: logger.NewNop()})
	r.svc.SetAssetSelections(r.sel, r.marks)
	r.sc = testScan("nuclei")
	r.sc.CreatedBy = &r.owner
	r.sc.SetAssetSelection(rule)
	return r
}

func (r *selectionRun) run() (*resolvedTargets, error) {
	r.t.Helper()
	ctx, err := r.svc.withSelection(context.Background(), r.sc)
	if err != nil {
		return nil, err
	}
	return r.svc.resolveScanTargets(ctx, r.sc)
}

// R1, R4, R5, R6: the matches join direct targets and groups without
// duplicates, resolved once per run and as the owner; they are gated by id.
func TestSelectionRun_JoinsTheOtherTargets(t *testing.T) {
	r := newSelectionRun(t, "a.example.com", "typed.example.com", "in-group.example.com")
	r.svc.assetGroupRepo = &stubGroupAssetsRepo{assets: []*assetgroup.GroupAsset{{ID: r.ids["in-group.example.com"], Name: "in-group.example.com", Type: "domain"}}}
	r.sc.AssetGroupID = shared.NewID()
	r.sc.SetTargets([]string{"typed.example.com"})
	got, err := r.run()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"a.example.com": true, "typed.example.com": true, "in-group.example.com": true}
	if len(got.Targets) != len(want) {
		t.Fatalf("targets %v", got.Targets)
	}
	for _, n := range got.Targets {
		if !want[n] {
			t.Fatalf("targets %v", got.Targets)
		}
	}
	if !reflect.DeepEqual(r.sel.asked, []shared.ID{r.owner}) {
		t.Fatalf("resolved %d times, for %v, want once for the owner %v", len(r.sel.asked), r.sel.asked, r.owner)
	}
	if got.Inventory["a.example.com"] != r.ids["a.example.com"] {
		t.Fatal("a match is not treated as an inventory asset")
	}
	if s := got.Selection; s == nil || s.Matched != 3 || s.OwnerID != r.owner.String() || s.Digest != r.sc.AssetSelection.Digest() || s.AssetsSHA == "" {
		t.Fatalf("what the run records: %+v", got.Selection)
	}
	if !reflect.DeepEqual(r.marks.empty, []bool{false}) {
		t.Fatalf("marks %v, want a match", r.marks.empty)
	}
}

// R6, R7: the gate decides every match, and the run says how many were left out.
func TestSelectionRun_PassesTheGate(t *testing.T) {
	r := newSelectionRun(t, "ok.example.com", "excluded.example.com")
	r.svc.scopeExclusions = &stubExclusions{values: map[string]bool{"excluded.example.com": true}}
	r.sel.members.Archived = 2
	got, err := r.run()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Targets, []string{"ok.example.com"}) || got.Excluded != 1 || got.Archived != 2 {
		t.Fatalf("targets %v, excluded %d, archived %d", got.Targets, got.Excluded, got.Archived)
	}
}

// R5: a match outside the data scope of the person who starts the run is left
// out and counted; its name appears nowhere.
func TestSelectionRun_StarterSeesLess(t *testing.T) {
	r := newSelectionRun(t, "mine.example.com", "secret.example.com")
	r.act.assets[r.ids["secret.example.com"]] = true
	got, err := r.run()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Targets, []string{"mine.example.com"}) || got.Selection == nil || got.Selection.Withheld != 1 {
		t.Fatalf("targets %v, selection %+v", got.Targets, got.Selection)
	}
	if text := strings.Join(got.Warnings, " "); strings.Contains(text, "secret") || !strings.Contains(text, "1 asset") {
		t.Fatalf("warnings %q", text)
	}
	for reason, names := range got.SkippedNames {
		if strings.Contains(strings.Join(names, " "), "secret") {
			t.Fatalf("the name is listed under %s", reason)
		}
	}
}

// R8: no match is a refusal of its own when nothing else is left, a warning
// otherwise, and marked either way.
func TestSelectionRun_NoMatch(t *testing.T) {
	r := newSelectionRun(t)
	if _, err := r.run(); domainCode(err) != CodeSelectionNoMatch {
		t.Fatalf("a rule without a match: %v", err)
	}
	if !reflect.DeepEqual(r.marks.empty, []bool{true}) {
		t.Fatalf("marks %v", r.marks.empty)
	}
	r = newSelectionRun(t)
	r.sc.SetTargets([]string{"typed.example.com"})
	got, err := r.run()
	if err != nil || !reflect.DeepEqual(got.Targets, []string{"typed.example.com"}) || len(got.Warnings) == 0 {
		t.Fatalf("with a direct target: %+v, %v", got, err)
	}
	if !reflect.DeepEqual(r.marks.empty, []bool{true}) {
		t.Fatalf("marks %v", r.marks.empty)
	}
}

// R9, R11: the resolver's refusals stop the run, also with other targets, and
// are not "matched nothing".
func TestSelectionRun_ResolverRefuses(t *testing.T) {
	for _, code := range []string{selectionapp.CodeTooLarge, selectionapp.CodeInvalid, selectionapp.CodeNoAccess} {
		r := newSelectionRun(t)
		r.sel.err = shared.NewDomainError(code, "refused", shared.ErrValidation)
		r.sc.SetTargets([]string{"typed.example.com"})
		if _, err := r.run(); domainCode(err) != code {
			t.Errorf("%s: %v", code, err)
		}
		if len(r.marks.empty) != 0 {
			t.Errorf("%s: marked %v", code, r.marks.empty)
		}
	}
}

// R10: every run of a scan with a rule needs an active owner, whoever starts
// it; a check that cannot be made refuses.
func TestSelectionRun_NeedsAnActiveOwner(t *testing.T) {
	r := newSelectionRun(t, "a.example.com")
	r.sc.CreatedBy = nil
	if _, err := r.run(); !errors.Is(err, ErrScanHasNoOwner) {
		t.Errorf("no owner: %v", err)
	}
	r = newSelectionRun(t, "a.example.com")
	r.svc.ownerActivity = stubActivity{active: false}
	if _, err := r.run(); !errors.Is(err, ErrScanOwnerInactive) {
		t.Errorf("suspended owner: %v", err)
	}
	r = newSelectionRun(t, "a.example.com")
	r.svc.ownerActivity = stubActivity{err: errors.New("database down")}
	if _, err := r.run(); err == nil {
		t.Error("an owner that could not be checked was accepted")
	}
	for _, unwired := range []*Service{{logger: logger.NewNop()}} {
		if _, err := unwired.withSelection(context.Background(), r.sc); err == nil {
			t.Error("a server that cannot resolve rules ran the scan without its rule")
		}
	}
	if len(r.sel.asked) != 0 {
		t.Error("resolved although the owner was refused")
	}
}

// R11: a stored rule that cannot be read refuses the run; it is never "no rule".
func TestSelectionRun_UnreadableRule(t *testing.T) {
	r := newSelectionRun(t)
	r.sc.AssetSelection = nil
	r.sc.SetTargets([]string{"typed.example.com"})
	r.sc.MarkSettingUnreadable("asset_selection")
	if _, err := r.svc.withSelection(context.Background(), r.sc); domainCode(err) != selectionapp.CodeInvalid {
		t.Fatalf("unreadable rule: %v", err)
	}
}

// A scan with no target of any kind says so, and names the way its rule can
// have got lost.
func TestSelectionRun_NoTargetsAtAll(t *testing.T) {
	r := newSelectionRun(t)
	r.sc.AssetSelection = nil
	got, err := r.svc.resolveScanTargets(context.Background(), r.sc)
	if err != nil {
		t.Fatal(err)
	}
	err = recordResolvedTargets(r.sc, got, map[string]any{})
	if domainCode(err) != "NO_TARGETS" || !strings.Contains(err.Error(), "older version") {
		t.Fatalf("no target: %v", err)
	}
}

// R12: who edits a scan with a rule; a check that cannot be made refuses.
func TestSelection_WhoMayEdit(t *testing.T) {
	r := newSelectionRun(t)
	other := shared.NewID().String()
	for name, c := range map[string]struct {
		actor  string
		access OrganizationAccess
		adds   bool
		plain  bool
		ok     bool
	}{
		"the owner":                       {actor: r.owner.String(), ok: true},
		"sees the whole organization":     {actor: other, access: stubOrgAccess{all: true}, ok: true},
		"sees a part":                     {actor: other, access: stubOrgAccess{}},
		"the check fails":                 {actor: other, access: stubOrgAccess{all: true, err: errors.New("database down")}},
		"not wired":                       {actor: other},
		"nobody":                          {access: stubOrgAccess{}},
		"no rule":                         {actor: other, plain: true, ok: true},
		"no rule, and this edit adds one": {actor: other, plain: true, adds: true, access: stubOrgAccess{}},
	} {
		sc := *r.sc
		if c.plain {
			sc.AssetSelection = nil
		}
		r.svc.SetOrganizationAccess(c.access)
		if err := r.svc.requireSelectionEditor(context.Background(), &sc, c.actor, c.adds); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	sc := *r.sc
	sc.AssetSelection = nil
	sc.MarkSettingUnreadable("asset_selection")
	r.svc.SetOrganizationAccess(stubOrgAccess{})
	if err := r.svc.requireSelectionEditor(context.Background(), &sc, other, false); err == nil {
		t.Error("someone else edits a scan whose rule cannot be read")
	}
}

type stubOrgAccess struct {
	all bool
	err error
}

func (a stubOrgAccess) FullDataCaller(context.Context, shared.ID) (bool, error) { return a.all, a.err }

// A rule sent back unchanged with another edit is not refused for what became
// of it since; a new one is, and a failed check refuses both.
func TestSelection_UnchangedRuleStaysEditable(t *testing.T) {
	r := newSelectionRun(t)
	other, err := assetlist.ParseSelection([]byte(`{"v":1,"filter":{"field":"tag","op":"in","value":["env:dev"]}}`), assetselection.PurposeScan)
	if err != nil {
		t.Fatal(err)
	}
	gone := shared.NewDomainError(selectionapp.CodeInvalid, "gone", shared.ErrValidation)
	for _, c := range []struct {
		sel *assetselection.Selection
		err error
		ok  bool
	}{{r.sc.AssetSelection, gone, true}, {other, gone, false}, {r.sc.AssetSelection, errors.New("database down"), false}} {
		sc := *r.sc
		r.sel.err = c.err
		if err := r.svc.applySelectionEdit(context.Background(), &sc, c.sel); (err == nil) != c.ok {
			t.Errorf("%v: %v", c.err, err)
		}
		if sc.AssetSelectionMatched != nil {
			t.Error("a number although nothing was counted")
		}
	}
}

// The approval facts of a run come from the list the run resolved, not from a
// second resolution.
func TestSelection_ApprovalReadsTheRunsList(t *testing.T) {
	r := newSelectionRun(t, "a.example.com", "b.example.com")
	assets := &stubApprovalAssets{}
	gate := &stubApprovalGate{}
	r.svc.SetApprovalGate(gate, assets)
	ctx, err := r.svc.withSelection(context.Background(), r.sc)
	if err != nil {
		t.Fatal(err)
	}
	r.sel.members.Assets = r.sel.members.Assets[:1]
	if err := r.svc.requireApproval(ctx, r.sc, ""); err != nil {
		t.Fatal(err)
	}
	if len(assets.gotAssets) != 2 || len(r.sel.asked) != 1 {
		t.Fatalf("the rules read %d assets, resolved %d times", len(assets.gotAssets), len(r.sel.asked))
	}
	if gate.def.AssetSelectionOwner != r.owner.String() || gate.def.AssetSelection["filter"] == nil {
		t.Fatalf("definition: %+v", gate.def)
	}
	if gate.facts.TargetCount != 2 || gate.facts.MaxCriticality != "high" || len(gate.facts.AssetTags) != 1 {
		t.Fatalf("facts: %+v", gate.facts)
	}
	// One the scan also names is counted once.
	r.sc.SetTargets([]string{"A.example.com"})
	if err := r.svc.requireApproval(ctx, r.sc, ""); err != nil || gate.facts.TargetCount != 2 {
		t.Fatalf("one asset also named: %d targets (%v)", gate.facts.TargetCount, err)
	}
	// A scan without a rule keeps the definition it was approved with.
	r.sc.SetAssetSelection(nil)
	def, _, err := r.svc.GovernanceSubjectOf(context.Background(), r.sc)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(def); strings.Contains(string(b), "asset_selection") {
		t.Fatalf("definition without a rule: %s", b)
	}
}

// R15: a refused automatic run records the rule, who it was resolved as and
// what it matched.
func TestSelection_RefusedAutomaticRunIsAudited(t *testing.T) {
	r := newSelectionRun(t)
	rec := &recordingAudit{}
	r.svc.auditService = rec
	trace := &selectionTrace{}
	_, err := r.svc.withSelection(context.WithValue(context.Background(), selectionTraceKey{}, trace), r.sc)
	r.svc.auditSelectionRefusal(context.Background(), r.sc, TriggerScanExecInput{}, trace, err)
	if len(rec.events) != 1 {
		t.Fatalf("%d entries", len(rec.events))
	}
	m := rec.events[0].Metadata
	if m["refusal_code"] != CodeSelectionNoMatch || m["assets_matched"] != 0 || m["targets_sent"] != 0 ||
		m["asset_selection_owner"] != r.owner.String() || !strings.Contains(m["asset_selection"].(string), "env:prod") {
		t.Fatalf("entry: %v", m)
	}
	r.sc.SetAssetSelection(nil)
	r.svc.auditSelectionRefusal(context.Background(), r.sc, TriggerScanExecInput{}, trace, err)
	if len(rec.events) != 1 {
		t.Fatal("a scan without a rule gets an entry it did not have before")
	}
}

// Assets chosen by a rule are kept off shared sensors, as those of a group are.
func TestSelection_StaysOnOwnSensors(t *testing.T) {
	r := newSelectionRun(t)
	r.sc.SensorPreference = scan.SensorPreferenceAuto
	if got := r.svc.scanPlacement(context.Background(), r.sc); got != attribution.PlacementTenant {
		t.Fatalf("placement %v", got)
	}
	if !r.sc.TargetsInventory() || r.sc.HasAssetGroup() {
		t.Fatal("a rule is not an inventory target, or counts as a group")
	}
}

// Both lists at their limits: the names are looked up, not searched one by one.
func TestSelection_ApprovalFactsAtTheLimits(t *testing.T) {
	const matches, typed = selectionapp.MaxMatches, 10000
	selected := make([]groupScanMember, matches)
	names := make([]string, typed)
	for i := range selected {
		selected[i] = groupScanMember{ID: shared.NewID(), Name: fmt.Sprintf("HOST-%05d.example.com", i)}
	}
	for i := range names {
		names[i] = fmt.Sprintf("host-%05d.example.com", matches-typed/2+i) // half of them match
	}
	assets := &stubApprovalAssets{}
	svc := &Service{governanceAssets: assets}
	var facts scangov.Facts
	start := time.Now()
	if err := svc.addSelectionFacts(context.Background(), shared.NewID(), selected, names, &facts); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v", took)
	}
	if want := matches - typed/2; facts.TargetCount != want || len(assets.gotAssets) != want {
		t.Fatalf("counted %d, read %d, want %d", facts.TargetCount, len(assets.gotAssets), want)
	}
}
