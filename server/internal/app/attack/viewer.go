package attack

import (
	"context"
	"fmt"
	"sort"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Who sees which findings behind the chains and scores.
//
// The graph results are cached per organization and count every open finding.
// A pentest finding is for the members of its campaign only, so each cached
// number is kept in two parts: the shared part (no pentest findings) and the
// total. An administrator gets the total. Anyone else gets the shared part
// plus the pentest findings they may see, read for that person on every
// request and never cached. A chain with nothing left for the viewer is not
// shown, because its existence says that the target has such a finding.

// viewerPentestCounts returns the pentest findings per asset the viewer of
// ctx may see, or all = true for an administrator. A context without a viewer
// is a member of no campaign.
func (s *SurfaceService) viewerPentestCounts(ctx context.Context, tenantID shared.ID) (counts map[string]vulnerability.PentestAssetCounts, all bool, err error) {
	v, ok := shared.FindingViewerOf(ctx)
	if !ok {
		ctx = s.dataScope.WithFindingViewer(ctx)
		v, _ = shared.FindingViewerOf(ctx)
	}
	if v.Admin {
		return nil, true, nil
	}
	if s.findingRisk == nil {
		return nil, false, nil
	}
	counts, err = s.findingRisk.PentestCountsByAsset(ctx, tenantID)
	if err != nil {
		return nil, false, fmt.Errorf("load visible pentest counts: %w", err)
	}
	return counts, false, nil
}

// SharedExposureChains returns the chains built from the findings that every
// person with the asset in scope may see. Results stored once for everybody
// (threat models, priorities) use it, never the full set.
func (s *SurfaceService) SharedExposureChains(ctx context.Context, tenantID shared.ID) (*ExposureChainResult, error) {
	res, err := s.GetExposureChains(ctx, tenantID)
	if err != nil || res == nil {
		return res, err
	}
	narrowChains(res, nil)
	return res, nil
}

// narrowChains rewrites res, the caller's own copy, to the shared counts plus
// the given pentest counts, and ranks it again.
func narrowChains(res *ExposureChainResult, pentest map[string]vulnerability.PentestAssetCounts) {
	kept := make([]ExposureChain, 0, len(res.Chains))
	entries := map[string]struct{}{}
	for _, c := range res.Chains {
		p := pentest[c.TargetID]
		c.KEVCount, c.CriticalCount = c.shared.kev+p.KEV, c.shared.critical+p.Critical
		if c.KEVCount == 0 && c.CriticalCount == 0 {
			continue
		}
		c.Score = chainScore(&c)
		kept = append(kept, c)
		entries[c.EntryPointID] = struct{}{}
	}
	rankChains(kept)
	res.Chains = kept
	res.Summary.TotalChains, res.Summary.TargetsAtRisk = len(kept), len(kept)
	// The entry of a chain that is not shown does not count either.
	res.Summary.EntryPoints = len(entries)
}

// narrowScores rewrites the finding counts and the scores of res, the
// caller's own copy, like narrowChains. The basis is replaced, not changed:
// it is shared with the cache.
func narrowScores(res *PathScoringResult, pentest map[string]vulnerability.PentestAssetCounts) {
	src := res.TopAssets
	if res.basis != nil {
		src = res.basis.all
	}
	all, changed := make([]AssetPathScore, len(src)), false
	for i, a := range src {
		if n := a.sharedFindings + pentest[a.AssetID].Open; n != a.FindingCount {
			a.FindingCount, a.PathScore, changed = n, pathScore(a.graphScore, n), true
		}
		all[i] = a
	}
	if !changed {
		return
	}
	rankScores(all)
	if res.basis != nil {
		res.basis = &pathBasis{all: all, depth: res.basis.depth, edgeNodes: res.basis.edgeNodes}
	}
	res.TopAssets = append([]AssetPathScore(nil), all[:min(len(all), attackPathTopN)]...)
}

// pathScore adds the open findings to the score of the graph alone.
func pathScore(graphScore float64, findings int) float64 { return graphScore + float64(findings)*0.5 }

// rankScores sorts by score, then by reach, then by name for stability.
func rankScores(scored []AssetPathScore) {
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].PathScore != scored[j].PathScore {
			return scored[i].PathScore > scored[j].PathScore
		}
		if scored[i].ReachableFrom != scored[j].ReachableFrom {
			return scored[i].ReachableFrom > scored[j].ReachableFrom
		}
		return scored[i].Name < scored[j].Name
	})
}

// rankChains sorts by urgency, then shorter path, then name for stability.
func rankChains(chains []ExposureChain) {
	sort.Slice(chains, func(i, j int) bool {
		if chains[i].Score != chains[j].Score {
			return chains[i].Score > chains[j].Score
		}
		if chains[i].Length != chains[j].Length {
			return chains[i].Length < chains[j].Length
		}
		if chains[i].TargetName != chains[j].TargetName {
			return chains[i].TargetName < chains[j].TargetName
		}
		return chains[i].TargetID < chains[j].TargetID
	})
}
