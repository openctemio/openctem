package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type oracleNodes struct {
	asset.Repository
	nodes []asset.AssetNode
}

func (o oracleNodes) ListAllNodes(context.Context, shared.ID) ([]asset.AssetNode, error) {
	return o.nodes, nil
}

type oracleEdges struct {
	asset.RelationshipRepository
	edges []asset.RelationshipEdge
}

func (o oracleEdges) ListAllEdges(context.Context, shared.ID) ([]asset.RelationshipEdge, error) {
	return o.edges, nil
}

type oracleRisk map[string]int

func (r oracleRisk) KEVCriticalCountsByAsset(context.Context, shared.ID) (map[string]vulnerability.AssetRiskCounts, error) {
	out := map[string]vulnerability.AssetRiskCounts{}
	for id, n := range r {
		out[id] = vulnerability.AssetRiskCounts{KEV: n, SharedKEV: n}
	}
	return out, nil
}

func (r oracleRisk) PentestCountsByAsset(context.Context, shared.ID) (map[string]vulnerability.PentestAssetCounts, error) {
	return nil, nil
}

// The oracle sees every chain, not only the 100 best: an asset on the 150th
// chain is still "reachable" for priority classification.
func TestReachabilityOracle_SeesChainsBeyondTheAPICap(t *testing.T) {
	nodes := []asset.AssetNode{{ID: "entry", Name: "entry", AssetType: "host", Exposure: "public", Criticality: "low"}}
	var edges []asset.RelationshipEdge
	risk := oracleRisk{}
	const n = 150
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("t%03d", i)
		nodes = append(nodes, asset.AssetNode{ID: id, Name: id, AssetType: "host", Exposure: "private", Criticality: "medium"})
		edges = append(edges, asset.RelationshipEdge{SourceAssetID: "entry", TargetAssetID: id, Type: asset.RelTypeExposes})
		risk[id] = n - i
	}
	surface := attack.NewSurfaceService(oracleNodes{nodes: nodes}, oracleEdges{edges: edges}, logger.NewNop())
	surface.SetFindingRiskCounter(risk)

	set, err := newReachabilityOracle(surface, time.Minute, logger.NewNop()).ReachableFromPublic(context.Background(), shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if !set["t149"] || !set["t100"] || !set["entry"] {
		t.Fatalf("oracle misses assets beyond the first 100 chains (set size %d)", len(set))
	}
}

type pentestOnlyRisk struct{ oracleRisk }

func (pentestOnlyRisk) KEVCriticalCountsByAsset(context.Context, shared.ID) (map[string]vulnerability.AssetRiskCounts, error) {
	return map[string]vulnerability.AssetRiskCounts{"db": {Critical: 1}}, nil
}

// A path that exists only because of a pentest finding raises the priority of
// pentest findings, not of the others: people outside the campaign see those.
func TestReachabilityOracle_PentestOnlyPath(t *testing.T) {
	surface := attack.NewSurfaceService(
		oracleNodes{nodes: []asset.AssetNode{{ID: "web", Exposure: "public"}, {ID: "db", Exposure: "private"}}},
		oracleEdges{edges: []asset.RelationshipEdge{{SourceAssetID: "web", TargetAssetID: "db", Type: asset.RelTypeExposes}}}, logger.NewNop())
	surface.SetFindingRiskCounter(pentestOnlyRisk{})
	o := newReachabilityOracle(surface, time.Minute, logger.NewNop())
	tenant := shared.NewID()
	everybody, err := o.ReachableFromPublic(context.Background(), tenant)
	if err != nil || len(everybody) != 0 {
		t.Errorf("reachable for everybody = %v (%v), want none", everybody, err)
	}
	pentest, err := o.ReachableForPentest(context.Background(), tenant)
	if err != nil || !pentest["web"] || !pentest["db"] {
		t.Errorf("reachable for pentest findings = %v (%v), want web and db", pentest, err)
	}
}

type countingRisk struct {
	oracleRisk
	calls *int
	fail  *error
	took  func()
}

func (r countingRisk) KEVCriticalCountsByAsset(context.Context, shared.ID) (map[string]vulnerability.AssetRiskCounts, error) {
	*r.calls++
	r.took()
	if *r.fail != nil {
		return nil, *r.fail
	}
	return map[string]vulnerability.AssetRiskCounts{"db": {KEV: 1, SharedKEV: 1}}, nil
}

// A lookup that fails after a long time is not repeated in every run of the
// priority queue: on a very large tenant each run would spend its time on it.
func TestReachabilityOracle_SlowFailurePauses(t *testing.T) {
	var (
		calls  int
		fail   = errors.New("statement timeout")
		clock  = time.Now()
		takes  = 30 * time.Second
		tenant = shared.NewID()
		ctx    = context.Background()
	)
	surface := attack.NewSurfaceService(
		oracleNodes{nodes: []asset.AssetNode{{ID: "web", Exposure: "public"}, {ID: "db", Exposure: "private"}}},
		oracleEdges{edges: []asset.RelationshipEdge{{SourceAssetID: "web", TargetAssetID: "db", Type: asset.RelTypeExposes}}}, logger.NewNop())
	surface.SetFindingRiskCounter(countingRisk{calls: &calls, fail: &fail, took: func() { clock = clock.Add(takes) }})
	o := newReachabilityOracle(surface, time.Minute, logger.NewNop())
	o.now = func() time.Time { return clock }

	// The failure is reported once; until the pause is over it is not repeated.
	if _, err := o.ReachableFromPublic(ctx, tenant); err == nil || errors.Is(err, finding.ErrReachabilityPaused) {
		t.Fatalf("first failure = %v, want the failure itself", err)
	}
	first := calls
	if _, err := o.ReachableFromPublic(ctx, tenant); !errors.Is(err, finding.ErrReachabilityPaused) {
		t.Fatalf("during the pause = %v, want ErrReachabilityPaused", err)
	}
	if calls != first {
		t.Fatalf("looked up %d times more during the pause", calls-first)
	}
	// Another tenant is not affected.
	if _, err := o.ReachableFromPublic(ctx, shared.NewID()); err == nil || errors.Is(err, finding.ErrReachabilityPaused) {
		t.Fatalf("another tenant = %v, want its own lookup", err)
	}

	// After the pause it is looked up again, and a success ends it.
	fail = nil
	clock = clock.Add(reachabilityPause + time.Second)
	set, err := o.ReachableFromPublic(ctx, tenant)
	if err != nil || !set["db"] {
		t.Fatalf("after the pause = %v (%v), want db", set, err)
	}

	// A later slow failure answers with the last known set.
	fail = errors.New("statement timeout")
	clock = clock.Add(time.Hour)
	o.surface = attack.NewSurfaceService(oracleNodes{nodes: []asset.AssetNode{{ID: "web", Exposure: "public"}}}, oracleEdges{}, logger.NewNop())
	o.surface.SetFindingRiskCounter(countingRisk{calls: &calls, fail: &fail, took: func() { clock = clock.Add(takes) }})
	for range 2 {
		if set, err = o.ReachableFromPublic(ctx, tenant); err != nil || !set["db"] {
			t.Fatalf("with an older set known = %v (%v), want db", set, err)
		}
	}

	// A quick failure is repeated: it costs nothing.
	takes = 0
	other := shared.NewID()
	_, _ = o.ReachableFromPublic(ctx, other)
	before := calls
	if _, err := o.ReachableFromPublic(ctx, other); errors.Is(err, finding.ErrReachabilityPaused) || calls == before {
		t.Fatalf("a quick failure paused the lookup (%v)", err)
	}
}
