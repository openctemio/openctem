package attack

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The steps every route to a target needs (docs/specs/exposure-chains.md, R1).

// requiredOn returns the required steps of the chain to target.
func requiredOn(t *testing.T, res *ExposureChainResult, target string) []string {
	t.Helper()
	for _, c := range res.Chains {
		if c.TargetID != target {
			continue
		}
		out := []string{}
		for _, h := range c.Hops {
			if h.Required {
				out = append(out, h.AssetID)
			}
		}
		return out
	}
	t.Fatalf("no chain to %s", target)
	return nil
}

func TestRequiredSteps(t *testing.T) {
	expose := func(pairs ...string) (out []asset.RelationshipEdge) {
		for _, p := range pairs {
			a, b, _ := strings.Cut(p, ">")
			out = append(out, edge(a, b, asset.RelTypeExposes))
		}
		return out
	}
	tests := []struct {
		name   string
		public string
		edges  []asset.RelationshipEdge
		want   map[string][]string
	}{
		{"one route needs every step", "gate", expose("gate>app", "app>t1"),
			map[string][]string{"t1": {"gate", "app"}}},
		{"a second entry point frees one of three targets", "gate shop", expose("gate>app", "app>t1", "app>t2", "app>t3", "shop>t3"),
			map[string][]string{"t1": {"gate", "app"}, "t2": {"gate", "app"}, "t3": {}}},
		{"two ways around a step meet again", "gate", expose("gate>a", "gate>b", "a>mid", "b>mid", "mid>t1"),
			map[string][]string{"t1": {"gate", "mid"}}},
		{"a longer way around still counts", "gate", expose("gate>a", "a>t1", "gate>b", "b>c", "c>t1"),
			map[string][]string{"t1": {"gate"}}},
		{"a loop back is not another way", "gate", expose("gate>a", "a>t1", "t1>a", "a>gate"),
			map[string][]string{"t1": {"gate", "a"}}},
		{"a target on the internet needs nothing", "gate t1", expose("gate>t1"),
			map[string][]string{"t1": {}}},
		{"a target on the way to another one is a step", "gate", expose("gate>t1", "t1>t2"),
			map[string][]string{"t1": {"gate"}, "t2": {"gate", "t1"}}},
		{"an asset the internet does not reach is no way in", "gate", expose("gate>a", "a>t1", "island>t1"),
			map[string][]string{"t1": {"gate", "a"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var nodes []asset.AssetNode
			critical := map[string]int{}
			for _, id := range []string{"gate", "shop", "app", "a", "b", "c", "mid", "island", "t1", "t2", "t3"} {
				exposure := "private"
				if slices.Contains(strings.Fields(tt.public), id) {
					exposure = "public"
				}
				nodes = append(nodes, node(id, exposure, "medium", false))
				if id[0] == 't' {
					critical[id] = 1
				}
			}
			res := buildExposureChains(nodes, tt.edges, riskCounts(nil, critical))
			for target, want := range tt.want {
				if got := requiredOn(t, res, target); !slices.Equal(got, want) {
					t.Errorf("%s needs %v, want %v", target, got, want)
				}
			}
		})
	}
}

// reachedWithout returns the targets the internet reaches when one asset is
// taken out of the graph ("" takes out none): the plain definition of
// "every route needs it".
func reachedWithout(nodes []asset.AssetNode, edges []asset.RelationshipEdge, critical map[string]int, without string) map[string]bool {
	adj := map[string][]string{}
	for _, e := range edges {
		if e.SourceAssetID != without && e.TargetAssetID != without {
			adj[e.SourceAssetID] = append(adj[e.SourceAssetID], e.TargetAssetID)
		}
	}
	seen := map[string]bool{}
	var queue []string
	for _, n := range nodes {
		if n.Exposure == "public" && n.ID != without {
			seen[n.ID] = true
			queue = append(queue, n.ID)
		}
	}
	out := map[string]bool{}
	for h := 0; h < len(queue); h++ {
		if critical[queue[h]] > 0 {
			out[queue[h]] = true
		}
		for _, nb := range adj[queue[h]] {
			if !seen[nb] {
				seen[nb] = true
				queue = append(queue, nb)
			}
		}
	}
	return out
}

// layeredGraph is shaped like a real estate: a few entry points, and each
// asset hangs from one to three assets nearer to the internet, so shared
// steps are common. Some links point back.
func layeredGraph(n int, seed int64) ([]asset.AssetNode, []asset.RelationshipEdge, map[string]int) {
	rng := rand.New(rand.NewSource(seed))
	nodes := make([]asset.AssetNode, n)
	critical := map[string]int{}
	var edges []asset.RelationshipEdge
	entries := max(2, n/100)
	for i := range nodes {
		exposure := "private"
		if i < entries {
			exposure = "public"
		}
		nodes[i] = node(fmt.Sprintf("a%06d", i), exposure, "medium", false)
		if rng.Intn(100) < 5 {
			critical[nodes[i].ID] = 1
		}
		if i < entries {
			continue
		}
		for range 1 + rng.Intn(3) {
			from := i/10 + rng.Intn(i-i/10)
			edges = append(edges, edge(nodes[from].ID, nodes[i].ID, asset.RelTypeExposes))
			if rng.Intn(10) == 0 {
				edges = append(edges, edge(nodes[i].ID, nodes[from].ID, asset.RelTypeDependsOn))
			}
		}
	}
	return nodes, edges, critical
}

// A step is required exactly when removing its asset loses the target.
func TestRequiredSteps_SameAsRemovingTheAsset(t *testing.T) {
	marked := 0
	for seed := int64(1); seed <= 30; seed++ {
		nodes, edges, critical := layeredGraph(150, seed)
		if seed%3 == 0 {
			nodes, edges, critical = randomGraph(150, 8, 20, seed)
		}
		res := buildExposureChains(nodes, edges, riskCounts(nil, critical))
		without := map[string]map[string]bool{}
		for _, n := range nodes {
			without[n.ID] = reachedWithout(nodes, edges, critical, n.ID)
		}
		for _, c := range res.Chains {
			need := map[string]bool{}
			for _, h := range c.Hops {
				need[h.AssetID] = h.Required
				if h.Required {
					marked++
				}
			}
			for _, n := range nodes {
				if want := n.ID != c.TargetID && !without[n.ID][c.TargetID]; need[n.ID] != want {
					t.Fatalf("seed %d: target %s, step %s required %v, want %v", seed, c.TargetID, n.ID, need[n.ID], want)
				}
			}
		}
	}
	if marked < 100 {
		t.Fatalf("only %d required steps in all graphs: they do not test the rule", marked)
	}
}

// A hidden step never says that it is required, and an unmarked step is
// unmarked for every reader: a member who sees one of two routes is not told
// "only way", and gets nothing about the other one but that.
func TestRequiredSteps_DataScope(t *testing.T) {
	id := func() string { return shared.NewID().String() }
	gate, app, one, two := node(id(), "public", "low", false), node(id(), "private", "low", false), node(id(), "private", "high", false), node(id(), "private", "high", false)
	// The other, longer route to two, which the member below may not see.
	other, relay, relay2 := node(id(), "public", "low", false), node(id(), "private", "low", false), node(id(), "private", "low", false)
	nodes := []asset.AssetNode{gate, app, one, two, other, relay, relay2}
	edges := []asset.RelationshipEdge{edge(gate.ID, app.ID, asset.RelTypeExposes), edge(app.ID, one.ID, asset.RelTypeExposes),
		edge(app.ID, two.ID, asset.RelTypeExposes),
		edge(other.ID, relay.ID, asset.RelTypeExposes), edge(relay.ID, relay2.ID, asset.RelTypeExposes), edge(relay2.ID, two.ID, asset.RelTypeExposes)}
	see := func(assets ...asset.AssetNode) *ExposureChainResult {
		t.Helper()
		var ids []shared.ID
		for _, a := range assets {
			x, _ := shared.IDFromString(a.ID)
			ids = append(ids, x)
		}
		svc := NewSurfaceService(&fakeGraphNodes{nodes: nodes}, &fakeGraphEdges{edges: edges}, logger.NewNop())
		svc.SetFindingRiskCounter(chainRisk{one.ID: 1, two.ID: 1})
		svc.SetDataScope(restrictedEnforcer(ids...))
		res, err := svc.ExposureChainsForCaller(context.Background(), shared.NewID())
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	hops := see(app, one).Chains[0].Hops
	if hops[0] != (ChainHop{Hidden: true}) {
		t.Errorf("start %+v, want a hidden step and nothing else", hops[0])
	}
	if !hops[1].Required {
		t.Errorf("step %+v, want the visible one marked", hops[1])
	}
	res := see(gate, app, two)
	if got := requiredOn(t, res, two.ID); len(got) != 0 {
		t.Errorf("target with a second route needs %v, want nothing marked", got)
	}
	want := []ChainHop{{AssetID: gate.ID}, {AssetID: app.ID}, {AssetID: two.ID}}
	for i, h := range res.Chains[0].Hops {
		if len(res.Chains) != 1 || h.Hidden || h.AssetID != want[i].AssetID {
			t.Errorf("chains %+v, want the one visible route and nothing about another", res.Chains)
		}
	}
}

// BenchmarkBuildExposureChains_50kLayered measures a graph with shared steps
// (50,000 assets, about 100,000 edges, 1% public).
func BenchmarkBuildExposureChains_50kLayered(b *testing.B) {
	nodes, edges, critical := layeredGraph(50_000, 7)
	b.ResetTimer()
	for range b.N {
		buildExposureChains(nodes, edges, riskCounts(nil, critical))
	}
}
