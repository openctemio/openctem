package attack

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The figures beside the exposure chains (docs/specs/exposure-chains-honest-figures.md).

// Only a relationship a path can follow, between two assets of the graph, is
// relationship data.
func TestHasRelationshipData_OnlyRelationshipsAPathFollows(t *testing.T) {
	web, db := node(shared.NewID().String(), "public", "medium", false), node(shared.NewID().String(), "private", "high", false)
	nodes := []asset.AssetNode{web, db}
	gone := shared.NewID().String()
	tests := []struct {
		name  string
		edges []asset.RelationshipEdge
		want  bool
	}{
		{"none", nil, false},
		{"a protection link", []asset.RelationshipEdge{edge(web.ID, db.ID, asset.RelTypeProtectedBy)}, false},
		{"a link to a deleted asset", []asset.RelationshipEdge{edge(web.ID, gone, asset.RelTypeExposes)}, false},
		{"a link a path follows", []asset.RelationshipEdge{edge(web.ID, db.ID, asset.RelTypeExposes)}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := buildExposureChains(nodes, tt.edges, nil).Summary.HasRelationshipData; got != tt.want {
				t.Errorf("chains: %v, want %v", got, tt.want)
			}
			for _, restricted := range []bool{false, true} {
				svc := NewSurfaceService(&fakeGraphNodes{nodes: nodes}, &fakeGraphEdges{edges: tt.edges}, logger.NewNop())
				svc.SetDataScope(ownerEnforcer())
				if restricted {
					id, _ := shared.IDFromString(web.ID)
					svc.SetDataScope(restrictedEnforcer(id))
				}
				res, err := svc.AttackPathScoresForCaller(context.Background(), shared.NewID())
				if err != nil {
					t.Fatal(err)
				}
				if res.Summary.HasRelationshipData != tt.want {
					t.Errorf("scores, restricted %v: %v, want %v", restricted, res.Summary.HasRelationshipData, tt.want)
				}
			}
		})
	}
}

// Entry points are the starts of the chains, for an administrator as for a
// member: an internet-facing asset that leads nowhere is not counted, and a
// start the member may not see is counted without saying which it is.
func TestExposureChains_EntryPointsAreTheStartsOfTheChains(t *testing.T) {
	id := func() string { return shared.NewID().String() }
	web, db := node(id(), "public", "low", false), node(id(), "private", "high", false)
	nodes := []asset.AssetNode{web, db, node(id(), "public", "low", false), node(id(), "public", "low", false)}
	target, _ := shared.IDFromString(db.ID)
	for name, scope := range map[string]*datascope.Enforcer{"administrator": ownerEnforcer(), "member": restrictedEnforcer(target)} {
		t.Run(name, func(t *testing.T) {
			svc := NewSurfaceService(&fakeGraphNodes{nodes: nodes}, &fakeGraphEdges{edges: []asset.RelationshipEdge{edge(web.ID, db.ID, asset.RelTypeExposes)}}, logger.NewNop())
			svc.SetFindingRiskCounter(chainRisk{db.ID: 1})
			svc.SetDataScope(scope)
			res, err := svc.ExposureChainsForCaller(context.Background(), shared.NewID())
			if err != nil {
				t.Fatal(err)
			}
			if res.Summary.EntryPoints != 1 || res.Summary.TargetsAtRisk != 1 || len(res.Chains) != 1 {
				t.Fatalf("summary %+v, want 1 entry point and 1 target", res.Summary)
			}
			if hidden := res.Chains[0].Hops[0].Hidden; hidden != (name == "member") || hidden && res.Chains[0].EntryPointID != "" {
				t.Errorf("start %+v, want it hidden for the member only", res.Chains[0])
			}
		})
	}
}

// chainRisk is the number of known exploited findings per asset.
type chainRisk map[string]int

func (r chainRisk) KEVCriticalCountsByAsset(context.Context, shared.ID) (map[string]vulnerability.AssetRiskCounts, error) {
	return riskCounts(r, nil), nil
}

func (chainRisk) PentestCountsByAsset(context.Context, shared.ID) (map[string]vulnerability.PentestAssetCounts, error) {
	return nil, nil
}
