package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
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

func (r oracleRisk) KEVCriticalCountsByAsset(context.Context, shared.ID) (map[string]int, map[string]int, error) {
	return r, map[string]int{}, nil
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

	set, err := newReachabilityOracle(surface, time.Minute).ReachableFromPublic(context.Background(), shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if !set["t149"] || !set["t100"] || !set["entry"] {
		t.Fatalf("oracle misses assets beyond the first 100 chains (set size %d)", len(set))
	}
}

// An asset behind one that is excluded from scanning is as reachable as
// before: the exclusion is ours, not the attacker's, so it must not lower the
// priority of what lies behind it. An asset that is not on any path stays
// unreachable.
func TestReachabilityOracle_SeesBehindAnAssetExcludedFromScanning(t *testing.T) {
	nodes := []asset.AssetNode{
		{ID: "entry", Name: "entry", AssetType: "host", Exposure: "public", Criticality: "low"},
		{ID: "fragile", Name: "fragile", AssetType: "host", Exposure: "private", Criticality: "high", NotScanned: true},
		{ID: "database", Name: "database", AssetType: "host", Exposure: "private", Criticality: "high"},
		{ID: "island", Name: "island", AssetType: "host", Exposure: "private", Criticality: "high"},
	}
	edges := []asset.RelationshipEdge{
		{SourceAssetID: "entry", TargetAssetID: "fragile", Type: asset.RelTypeExposes},
		{SourceAssetID: "fragile", TargetAssetID: "database", Type: asset.RelTypeHasAccessTo},
	}
	surface := attack.NewSurfaceService(oracleNodes{nodes: nodes}, oracleEdges{edges: edges}, logger.NewNop())
	surface.SetFindingRiskCounter(oracleRisk{"database": 1, "island": 1})
	set, err := newReachabilityOracle(surface, time.Minute).ReachableFromPublic(context.Background(), shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if !set["database"] || !set["entry"] || set["island"] {
		t.Errorf("reachable %v, want the database behind the excluded asset and not the island", set)
	}
}
