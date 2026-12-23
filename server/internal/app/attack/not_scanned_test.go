package attack

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// notScannedGraph is vpn (public) -> gateway -> database (crown jewel), with
// the gateway excluded from scanning. It is a critical crown jewel too, and
// carries a known exploited finding: none of that may count.
type notScannedGraph struct {
	vpn, gateway, database asset.AssetNode
	svc                    *SurfaceService
	findings               *fakePathFindings
}

type fixedRisk map[string]int

func (r fixedRisk) KEVCriticalCountsByAsset(context.Context, shared.ID) (map[string]int, map[string]int, error) {
	return r, map[string]int{}, nil
}

func newNotScannedGraph(gatewayExposure string) *notScannedGraph {
	id := func() string { return shared.NewID().String() }
	g := &notScannedGraph{vpn: node(id(), "public", "medium", false), gateway: node(id(), gatewayExposure, "critical", true), database: node(id(), "private", "high", true)}
	g.gateway.Name, g.gateway.NotScanned = "fragile-gateway", true
	g.svc = NewSurfaceService(&fakeGraphNodes{nodes: []asset.AssetNode{g.vpn, g.gateway, g.database}}, &fakeGraphEdges{edges: []asset.RelationshipEdge{
		edge(g.vpn.ID, g.gateway.ID, asset.RelTypeExposes), edge(g.gateway.ID, g.database.ID, asset.RelTypeHasAccessTo)}}, logger.NewNop())
	g.svc.SetFindingRiskCounter(fixedRisk{g.gateway.ID: 5, g.database.ID: 1})
	g.findings = &fakePathFindings{byAsset: map[string]vulnerability.AssetPathFindings{
		g.vpn.ID: lead("vpn", "high", nil, false), g.gateway.ID: lead("gateway", "critical", nil, true), g.database.ID: lead("db", "critical", nil, true)}}
	g.svc.SetPathFindingReader(g.findings)
	return g
}

// An asset excluded from scanning still exists: a path runs through it, and
// the step says so. It is no target and adds to no figure.
func TestNotScanned_IsOnlyAStepOfAChain(t *testing.T) {
	g := newNotScannedGraph("private")
	g.svc.SetDataScope(ownerEnforcer())
	res, err := g.svc.ExposureChainsForCaller(context.Background(), shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Chains) != 1 || res.Summary.EntryPoints != 1 || res.Summary.TargetsAtRisk != 1 {
		t.Fatalf("chains %+v, summary %+v; want the one from the vpn to the database", res.Chains, res.Summary)
	}
	c := res.Chains[0]
	if c.EntryPointID != g.vpn.ID || c.TargetID != g.database.ID || len(c.Hops) != 3 {
		t.Fatalf("chain %+v", c)
	}
	for i, h := range c.Hops {
		if h.NotScanned != (i == 1) {
			t.Errorf("hop %d not_scanned = %v", i, h.NotScanned)
		}
	}
	if c.KEVCount != 1 {
		t.Errorf("KEV count %d, want the target's own 1", c.KEVCount)
	}
}

func TestNotScanned_IsNoRowOfThePathScores(t *testing.T) {
	g := newNotScannedGraph("private")
	res, err := g.svc.GetAttackPathScores(context.Background(), shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	want := PathSummary{TotalPaths: 1, EntryPoints: 1, ReachableAssets: 1, MaxDepth: 2, CriticalReachable: 1, CrownJewelsAtRisk: 1, HasRelationshipData: true}
	if res.Summary != want {
		t.Errorf("summary %+v, want %+v", res.Summary, want)
	}
	for _, a := range res.TopAssets {
		if a.AssetID == g.gateway.ID {
			t.Errorf("the asset is ranked: %+v", a)
		}
	}
}

func TestNotScanned_IsAMarkedStepOfTheRoutes(t *testing.T) {
	g := newNotScannedGraph("private")
	g.svc.SetDataScope(ownerEnforcer())
	ctx := context.Background()
	d, err := g.svc.PathDetailForCaller(ctx, shared.NewID(), g.database.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Paths) != 1 || len(d.Paths[0].Nodes) != 3 {
		t.Fatalf("routes %+v, want the one through the gateway", d.Paths)
	}
	n := nodeByKey(d, d.Paths[0].Nodes[1])
	if !n.NotScanned || n.Hidden || n.Name != "fragile-gateway" || n.Role != PathRoleHop || n.OpenFindings != 0 || n.Finding != nil || n.Basis != PathBasisAssumed {
		t.Errorf("step %+v", n)
	}
	for _, a := range g.findings.asked {
		if a == g.gateway.ID {
			t.Error("its findings were read")
		}
	}
	for _, c := range d.ChokePoints {
		if nodeByKey(d, c.Node).AssetID == g.gateway.ID {
			t.Error("it is a choke point")
		}
	}
	if _, err := g.svc.PathDetailForCaller(ctx, shared.NewID(), g.gateway.ID); err == nil {
		t.Error("it is a target of its own")
	}
}

// Who may not see the asset learns that something sits there and nothing
// else: not that it is excluded from scanning.
func TestNotScanned_MarkStaysInsideTheDataScope(t *testing.T) {
	g := newNotScannedGraph("private")
	id := func(n asset.AssetNode) shared.ID { v, _ := shared.IDFromString(n.ID); return v }
	g.svc.SetDataScope(restrictedEnforcer(id(g.vpn), id(g.database)))
	ctx := context.Background()
	chains, err := g.svc.ExposureChainsForCaller(ctx, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	detail, err := g.svc.PathDetailForCaller(ctx, shared.NewID(), g.database.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chains.Chains) != 1 || chains.Chains[0].Hops[1] != (ChainHop{Hidden: true}) {
		t.Errorf("chain steps %+v, want a hidden middle", chains.Chains)
	}
	for name, v := range map[string]any{"chains": chains, "routes": detail} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `"not_scanned"`) || strings.Contains(string(raw), g.gateway.ID) || strings.Contains(string(raw), "fragile") {
			t.Errorf("%s give the asset away: %s", name, raw)
		}
	}
}

// onlyWayIn makes the gateway the only internet-facing asset.
func onlyWayIn() *notScannedGraph {
	g := newNotScannedGraph("public")
	g.vpn.Exposure = "private"
	g.svc = NewSurfaceService(&fakeGraphNodes{nodes: []asset.AssetNode{g.vpn, g.gateway, g.database}}, &fakeGraphEdges{edges: []asset.RelationshipEdge{
		edge(g.gateway.ID, g.database.ID, asset.RelTypeHasAccessTo)}}, logger.NewNop())
	g.svc.SetFindingRiskCounter(fixedRisk{g.gateway.ID: 5, g.database.ID: 1})
	g.svc.SetPathFindingReader(g.findings)
	return g
}

// The only way in from the internet is an asset excluded from scanning: the
// path behind it is shown, starts with the mark, and the way in is counted
// apart, never as an entry point.
func TestNotScanned_OnlyWayInStartsThePath(t *testing.T) {
	g := onlyWayIn()
	g.svc.SetDataScope(ownerEnforcer())
	ctx := context.Background()
	res, err := g.svc.ExposureChainsForCaller(ctx, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Chains) != 1 || res.Chains[0].TargetID != g.database.ID || !res.Chains[0].Hops[0].NotScanned || res.Chains[0].EntryPointID != g.gateway.ID {
		t.Fatalf("chains %+v, want the one from the gateway, marked", res.Chains)
	}
	if res.Summary.EntryPoints != 0 || res.Summary.EntryPointsNotScanned != 1 {
		t.Errorf("chain summary %+v, want 0 entry points and 1 way in not scanned", res.Summary)
	}
	scores, err := g.svc.AttackPathScoresForCaller(ctx, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	want := PathSummary{TotalPaths: 1, EntryPointsNotScanned: 1, ReachableAssets: 1, MaxDepth: 1, CriticalReachable: 1, CrownJewelsAtRisk: 1, HasRelationshipData: true}
	if scores.Summary != want {
		t.Errorf("score summary %+v, want %+v", scores.Summary, want)
	}
	if a := scores.TopAssets[0]; a.AssetID != g.database.ID || a.ReachableFrom != 1 || a.ReachableFromNotScanned != 1 {
		t.Errorf("first row %+v, want the database, reachable from 1 way in that is not scanned", a)
	}
	d, err := g.svc.PathDetailForCaller(ctx, shared.NewID(), g.database.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Paths) != 1 {
		t.Fatalf("routes %+v", d.Paths)
	}
	if n := nodeByKey(d, d.Paths[0].Nodes[0]); n.Role != PathRoleEntry || !n.NotScanned || n.OpenFindings != 0 {
		t.Errorf("start %+v, want the marked gateway", n)
	}
}

// Who may not see that way in gets a path with a hidden start. No figure tells
// them that the start is excluded from scanning.
func TestNotScanned_HiddenStartGivesNothingAway(t *testing.T) {
	g := onlyWayIn()
	database, _ := shared.IDFromString(g.database.ID)
	g.svc.SetDataScope(restrictedEnforcer(database))
	ctx := context.Background()
	chains, err := g.svc.ExposureChainsForCaller(ctx, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if len(chains.Chains) != 1 || chains.Chains[0].Hops[0] != (ChainHop{Hidden: true}) || chains.Chains[0].EntryPointID != "" {
		t.Errorf("chains %+v, want one with a hidden start", chains.Chains)
	}
	if chains.Summary.EntryPoints != 1 || chains.Summary.EntryPointsNotScanned != 0 {
		t.Errorf("summary %+v, want the hidden start counted like any other", chains.Summary)
	}
	scores, err := g.svc.AttackPathScoresForCaller(ctx, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if len(scores.TopAssets) != 1 || scores.TopAssets[0].ReachableFrom != 1 || scores.TopAssets[0].ReachableFromNotScanned != 0 || scores.Summary.EntryPointsNotScanned != 0 {
		t.Errorf("scores %+v %+v", scores.Summary, scores.TopAssets)
	}
	detail, err := g.svc.PathDetailForCaller(ctx, shared.NewID(), g.database.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n := nodeByKey(detail, detail.Paths[0].Nodes[0]); !n.Hidden || n.NotScanned {
		t.Errorf("start %+v, want hidden without the mark", n)
	}
}

// Of two equally short ways in, the entry point is named.
func TestNotScanned_EntryPointGoesFirst(t *testing.T) {
	a, b, target := node("a", "public", "low", false), node("b", "public", "low", false), node("t", "private", "high", false)
	a.NotScanned = true
	res := buildExposureChains([]asset.AssetNode{a, b, target}, []asset.RelationshipEdge{
		edge("a", "t", asset.RelTypeExposes), edge("b", "t", asset.RelTypeExposes)}, map[string]int{"t": 1}, nil)
	if len(res.Chains) != 1 || res.Chains[0].EntryPointID != "b" || res.Summary.EntryPoints != 1 || res.Summary.EntryPointsNotScanned != 0 {
		t.Errorf("%+v", res)
	}
}

// A way in from the internet that is not scanned is still another way: the
// scanned entry point is not a step every route needs.
func TestNotScanned_StartIsAnotherRoute(t *testing.T) {
	skipped := node("skipped", "public", "medium", false)
	skipped.NotScanned = true
	nodes := []asset.AssetNode{node("gate", "public", "medium", false), skipped, node("app", "private", "medium", false), node("t1", "private", "high", false)}
	res := buildExposureChains(nodes, []asset.RelationshipEdge{
		edge("gate", "app", asset.RelTypeExposes), edge("skipped", "app", asset.RelTypeExposes), edge("app", "t1", asset.RelTypeExposes)}, nil, map[string]int{"t1": 1})
	if got := requiredOn(t, res, "t1"); !slices.Equal(got, []string{"app"}) {
		t.Errorf("t1 needs %v, want only app", got)
	}
}
