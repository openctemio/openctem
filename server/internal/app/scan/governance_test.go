package scan

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type stubApprovalAssets struct {
	reads     []string // which inventory reads ran
	gotAssets []shared.ID
	got       [][]string
	resp      scangov.AssetFacts
	digests   map[shared.ID]string
	digErr    error
}

func (s *stubApprovalAssets) GroupRuleDigests(_ context.Context, _ shared.ID, ids []shared.ID) (map[shared.ID]string, error) {
	out := map[shared.ID]string{}
	for _, id := range ids {
		if d, ok := s.digests[id]; ok {
			out[id] = d
		}
	}
	return out, s.digErr
}

func (s *stubApprovalAssets) TargetAssetFacts(_ context.Context, _ shared.ID, refs scangov.TargetRefs) (scangov.AssetFacts, error) {
	s.reads = append(s.reads, "targets")
	s.got, s.gotAssets = [][]string{refs.Names, refs.WildcardRoots}, refs.AssetIDs
	return s.resp, nil
}

func (s *stubApprovalAssets) SelectedAssetFacts(_ context.Context, _ shared.ID, assetIDs []shared.ID) (scangov.AssetFacts, error) {
	s.reads, s.gotAssets = append(s.reads, "matched"), assetIDs
	return s.resp, nil
}

type stubApprovalGate struct {
	err       error
	facts     scangov.Facts
	def       scangov.Definition
	governed  bool
	governErr error
}

func (g *stubApprovalGate) GovernsRuns(context.Context, shared.ID) (bool, error) {
	return g.governed, g.governErr
}

func (g *stubApprovalGate) CheckRun(_ context.Context, _ *scan.Scan, def scangov.Definition, f scangov.Facts, _ string) error {
	g.def, g.facts = def, f
	return g.err
}

// The facts the approval rules read come from the definition and the
// inventory: selectors, CIDR width, schedule, placement, the scanner's tier.
func TestGovernanceSubjectOf(t *testing.T) {
	assets := &stubApprovalAssets{resp: scangov.AssetFacts{Expanded: 40, Tags: []string{"production"}, MaxCriticality: "high"}}
	s := &Service{}
	s.SetApprovalGate(nil, assets)
	zone := shared.NewID()
	sc := &scan.Scan{TenantID: shared.NewID(), ScanType: scan.ScanTypeSingle, ScannerName: "nuclei",
		Targets:      []string{"App.Example.com", "*.example.org", "10.0.0.0/16", "203.0.113.7"},
		ScheduleType: scan.ScheduleDaily, SensorPreference: scan.SensorPreferencePlatform, ScanZoneID: &zone}
	def, f, err := s.GovernanceSubjectOf(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if !f.DynamicSelectors || f.WidestCIDRPrefix != 16 || !f.Recurring || f.SensorPlacement != "platform" || f.ZoneID != zone.String() {
		t.Fatalf("facts: %+v", f)
	}
	if f.TargetCount != 3+40 || f.MaxCriticality != "high" || len(f.AssetTags) != 1 {
		t.Fatalf("target facts: %+v", f)
	}
	if len(assets.got[0]) != 2 || assets.got[1][0] != "example.org" {
		t.Fatalf("asset lookup: %v", assets.got)
	}
	if f.IntensityTier != 1 || def.Intensity != "active" || def.ScannerName != "nuclei" || def.ScanZoneID != zone.String() {
		t.Fatalf("definition: %+v facts %+v", def, f)
	}
	sc.ScheduleType = scan.ScheduleManual
	if _, f, _ := s.GovernanceSubjectOf(context.Background(), sc); f.Recurring {
		t.Fatal("a manual scan is not recurring")
	}
}

// Every run passes the approval gate; its refusal refuses the run.
func TestRequireApproval(t *testing.T) {
	s := &Service{}
	sc := &scan.Scan{TenantID: shared.NewID(), ScanType: scan.ScanTypeSingle, ScannerName: "zap", Targets: []string{"a.example.com"}}
	if err := s.requireApproval(context.Background(), sc, ""); err != nil {
		t.Fatalf("no gate wired: %v", err)
	}
	g := &stubApprovalGate{err: scangov.ErrApprovalRequired, governed: true}
	s.SetApprovalGate(g, nil)
	if err := s.requireApproval(context.Background(), sc, ""); !errors.Is(err, scangov.ErrApprovalRequired) {
		t.Fatalf("gate refusal: %v", err)
	}
	if g.facts.IntensityTier != 2 || g.def.Digest() == "" {
		t.Fatalf("zap probes at T2: %+v", g.facts)
	}
}

// With approvals off no run reads its targets for them; a mode that cannot be
// read refuses the run.
func TestRequireApproval_OffReadsNothing(t *testing.T) {
	r := newSelectionRun(t, "a.example.com")
	assets, gate := &stubApprovalAssets{}, &stubApprovalGate{err: scangov.ErrApprovalRequired}
	r.svc.SetApprovalGate(gate, assets)
	r.sc.SetTargets([]string{"a.example.com", "*.example.org"})
	if err := r.svc.requireApproval(context.Background(), r.sc, ""); err != nil {
		t.Fatalf("approvals off: %v", err)
	}
	if len(assets.reads) != 0 || len(r.sel.asked) != 0 {
		t.Fatalf("approvals off, but read %v and resolved the rule %d times", assets.reads, len(r.sel.asked))
	}
	gate.governErr = errors.New("db down")
	if err := r.svc.requireApproval(context.Background(), r.sc, ""); err == nil {
		t.Fatal("a mode that cannot be read let the run start")
	}
}

// The rules read the scan declared intensity (RFC-071): a passive-tool scan
// declared intrusive is intrusive for approval, and changing the declared
// intensity changes what was approved. Never below what the tools probe.
func TestGovernanceSubjectOf_DeclaredIntensity(t *testing.T) {
	s := &Service{}
	sc := &scan.Scan{TenantID: shared.NewID(), ScanType: scan.ScanTypeSingle, ScannerName: "subfinder",
		Targets: []string{"example.com"}, Intensity: scan.IntensityIntrusive}
	def, f, err := s.GovernanceSubjectOf(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if f.IntensityTier != 2 || def.Intensity != "intrusive" {
		t.Fatalf("declared intrusive: tier %d intensity %s", f.IntensityTier, def.Intensity)
	}
	sc.Intensity = scan.IntensityPassive
	def2, f2, _ := s.GovernanceSubjectOf(context.Background(), sc)
	if f2.IntensityTier != 0 || def2.Intensity != "passive" || def2.Digest() == def.Digest() {
		t.Fatalf("declared passive: tier %d intensity %s, digest must change", f2.IntensityTier, def2.Intensity)
	}
	// A tool above the declared intensity is not hidden by it.
	sc.ScannerName = "zap"
	if _, f3, _ := s.GovernanceSubjectOf(context.Background(), sc); f3.IntensityTier != 2 {
		t.Fatalf("zap under a passive declaration: tier %d, want 2", f3.IntensityTier)
	}
}

// Approve, then edit the scan's step params: the definition the approval
// covers changes, so the approved digest no longer matches.
func TestGovernanceSubjectOf_StepParamsChangeTheDefinition(t *testing.T) {
	s := &Service{}
	s.SetApprovalGate(nil, &stubApprovalAssets{})
	sc := &scan.Scan{TenantID: shared.NewID(), ScanType: scan.ScanTypeSingle, ScannerName: "nuclei",
		Targets: []string{"app.example.com"}, ScheduleType: scan.ScheduleManual}
	approved, _, err := s.GovernanceSubjectOf(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	digest := approved.Digest()
	sc.StepParams = scan.StepParams{"*:vuln.templates": {"severity": []any{"info"}}}
	edited, _, err := s.GovernanceSubjectOf(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if edited.Digest() == digest {
		t.Fatal("editing step params after approval must need a new approval")
	}
	if _, ok := edited.StepParams["*:vuln.templates"]; !ok {
		t.Fatalf("definition lacks the step params: %+v", edited)
	}
}

// A scan command is refused while the mode is On or Strict, and when the
// mode cannot be read (fail closed); Off and an unwired gate refuse nothing.
func TestGateCommandPayload_ScanApprovalMode(t *testing.T) {
	ctx, tid := context.Background(), shared.NewID()
	payload := []byte(`{"scanner":"nuclei","target":"app.example.com"}`)

	s := &Service{}
	s.SetApprovalGate(&stubApprovalGate{governed: true}, nil)
	if _, err := s.GateCommandPayload(ctx, tid, nil, payload); !errors.Is(err, ErrCommandApprovalRequired) || !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("governed: %v, want ErrCommandApprovalRequired", err)
	}
	s.SetApprovalGate(&stubApprovalGate{governErr: errors.New("db down")}, nil)
	if _, err := s.GateCommandPayload(ctx, tid, nil, payload); err == nil || errors.Is(err, ErrCommandApprovalRequired) {
		t.Fatalf("unreadable mode: %v, want a refusal", err)
	}
	s.SetApprovalGate(&stubApprovalGate{}, nil)
	if err := s.refuseGovernedCommand(ctx, tid); err != nil {
		t.Fatalf("Off: %v", err)
	}
	if err := (&Service{}).refuseGovernedCommand(ctx, tid); err != nil {
		t.Fatalf("no gate: %v", err)
	}
}

// An approval of a scan on a group that fills itself from a rule binds the
// rule's digest: a widened rule changes the definition (a new approval is
// needed), a group without a rule leaves the definition as it was, and a
// read error refuses (the caller refuses the run).
func TestGovernanceSubjectOf_GroupRuleBindsTheApproval(t *testing.T) {
	ruled, plain := shared.NewID(), shared.NewID()
	assets := &stubApprovalAssets{digests: map[shared.ID]string{ruled: "sha256:a"}}
	s := &Service{}
	s.SetApprovalGate(nil, assets)
	sc := &scan.Scan{TenantID: shared.NewID(), ScanType: scan.ScanTypeSingle, ScannerName: "nuclei",
		AssetGroupID: plain, ScheduleType: scan.ScheduleManual}
	ctx := context.Background()

	before, _, err := s.GovernanceSubjectOf(ctx, sc)
	if err != nil || len(before.AssetGroupRules) != 0 {
		t.Fatalf("a group without a rule: %v %+v", err, before.AssetGroupRules)
	}
	sc.AssetGroupIDs = []shared.ID{ruled}
	approved, _, err := s.GovernanceSubjectOf(ctx, sc)
	if err != nil || approved.AssetGroupRules[ruled.String()] != "sha256:a" {
		t.Fatalf("rule digest not bound: %v %+v", err, approved.AssetGroupRules)
	}
	assets.digests[ruled] = "sha256:b"
	widened, _, err := s.GovernanceSubjectOf(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	if widened.Digest() == approved.Digest() {
		t.Fatal("a changed rule kept the approved digest")
	}
	if ch := scangov.Diff(approved, widened); len(ch) != 1 || ch[0].Field != "asset_group_rules" {
		t.Fatalf("diff = %+v, want asset_group_rules only", ch)
	}
	assets.digErr = errors.New("db down")
	if _, _, err := s.GovernanceSubjectOf(ctx, sc); err == nil {
		t.Fatal("a rule digest read error was ignored")
	}
}
