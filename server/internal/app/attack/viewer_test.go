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

// viewerRisk answers the pentest counts of the viewer on ctx.
type viewerRisk struct {
	counts  map[string]vulnerability.AssetRiskCounts
	pentest map[shared.ID]map[string]vulnerability.PentestAssetCounts
}

func (r viewerRisk) KEVCriticalCountsByAsset(context.Context, shared.ID) (map[string]vulnerability.AssetRiskCounts, error) {
	return r.counts, nil
}

func (r viewerRisk) PentestCountsByAsset(ctx context.Context, _ shared.ID) (map[string]vulnerability.PentestAssetCounts, error) {
	v, _ := shared.FindingViewerOf(ctx)
	return r.pentest[v.UserID], nil
}

type viewerCallerKey struct{}

// One cached result, several people: each gets the shared counts plus the
// pentest findings they may see, and the rank follows their own counts.
func TestChainsAndScores_PerViewerOverOneCache(t *testing.T) {
	member, outsider, tenant := shared.NewID(), shared.NewID(), shared.NewID()
	// a is reached from its own entry point only.
	entryA, entry := uuidNode("entry-a", "public", 1), uuidNode("entry", "public", 1)
	a, b := uuidNode("a", "private", 1), uuidNode("b", "private", 1)
	a.FindingCount, a.SharedFindingCount = 9, 0 // only pentest findings
	b.FindingCount, b.SharedFindingCount = 1, 1
	risk := viewerRisk{
		counts: map[string]vulnerability.AssetRiskCounts{
			a.ID: {KEV: 2, Critical: 9},
			b.ID: {Critical: 1, SharedCritical: 1},
		},
		pentest: map[shared.ID]map[string]vulnerability.PentestAssetCounts{member: {a.ID: {Open: 9, KEV: 2, Critical: 9}}},
	}
	svc := NewSurfaceService(&fakeGraphNodes{nodes: []asset.AssetNode{entryA, entry, a, b}}, &fakeGraphEdges{edges: []asset.RelationshipEdge{
		edge(entryA.ID, a.ID, asset.RelTypeExposes), edge(entry.ID, b.ID, asset.RelTypeExposes),
	}}, logger.NewNop())
	svc.SetFindingRiskCounter(risk)
	aID, _ := shared.IDFromString(a.ID)
	bID, _ := shared.IDFromString(b.ID)
	svc.SetDataScope(datascope.New(fakeScopeRepo{inScope: map[string]bool{aID.String(): true, bID.String(): true}},
		func(ctx context.Context) datascope.Caller {
			c, _ := ctx.Value(viewerCallerKey{}).(datascope.Caller)
			return c
		}, logger.NewNop()))

	check := func(name string, c datascope.Caller, wantA bool) {
		t.Helper()
		ctx := context.WithValue(context.Background(), viewerCallerKey{}, c)
		chains, err := svc.ExposureChainsForCaller(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		scores, err := svc.AttackPathScoresForCaller(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		first, n, findings := b.ID, 1, 0
		if wantA {
			first, n, findings = a.ID, 2, 9
		}
		if len(chains.Chains) != n || chains.Summary.TotalChains != n || chains.Summary.TargetsAtRisk != n || chains.Summary.EntryPoints != n || chains.Chains[0].TargetID != first {
			t.Errorf("%s: %d chains, summary %+v, want %d with %s first", name, len(chains.Chains), chains.Summary, n, first)
		}
		if scores.TopAssets[0].AssetID != first {
			t.Errorf("%s: ranked first = %s, want %s", name, scores.TopAssets[0].AssetID, first)
		}
		for _, s := range scores.TopAssets {
			if s.AssetID == a.ID && s.FindingCount != findings {
				t.Errorf("%s: finding count = %d, want %d", name, s.FindingCount, findings)
			}
		}
	}
	admin := datascope.Caller{UserID: shared.NewID().String(), IsAdmin: true}
	for range 2 {
		check("administrator", admin, true)
		check("not in the campaign", datascope.Caller{UserID: outsider.String()}, false)
		check("member of the campaign", datascope.Caller{UserID: member.String()}, true)
		check("administrator's API key", datascope.Caller{UserID: outsider.String(), IsAdmin: true, APIKey: true}, false)
	}

	// Stored for everybody: never the pentest part, whoever asks.
	res, err := svc.SharedExposureChains(context.WithValue(context.Background(), viewerCallerKey{}, admin), tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Chains) != 1 || res.Chains[0].TargetID != b.ID {
		t.Errorf("shared chains = %d, want only the one to b", len(res.Chains))
	}
	if res.Summary.EntryPoints != 1 {
		t.Errorf("entry points = %d, want 1: the entry of the chain left out does not count", res.Summary.EntryPoints)
	}
}
