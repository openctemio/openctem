package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/attack"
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

	set, err := newReachabilityOracle(surface, time.Minute).ReachableFromPublic(context.Background(), shared.NewID())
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
	o := newReachabilityOracle(surface, time.Minute)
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
