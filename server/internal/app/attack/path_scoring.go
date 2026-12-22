// Package attack implements the application service for the attack bounded context — orchestrates pkg/domain/attack entities and cross-cutting concerns (audit, notifications, RBAC).
package attack

import (
	"context"
	"fmt"
	"sort"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// attackPathRelationshipTypes are the relationship types that represent
// lateral movement and attack progression. We traverse ONLY these types
// when computing reachability from public entry points.
var attackPathRelationshipTypes = map[asset.RelationshipType]bool{
	asset.RelTypeRunsOn:          true,
	asset.RelTypeDeployedTo:      true,
	asset.RelTypeContains:        true,
	asset.RelTypeExposes:         true,
	asset.RelTypeResolvesTo:      true,
	asset.RelTypeDependsOn:       true,
	asset.RelTypeSendsDataTo:     true,
	asset.RelTypeStoresDataIn:    true,
	asset.RelTypeAuthenticatesTo: true,
	asset.RelTypeGrantedTo:       true,
	asset.RelTypeHasAccessTo:     true,
	asset.RelTypeLoadBalances:    true,
}

// controlRelationshipTypes are relationships that indicate security controls.
// Assets protected by these add a "protected" flag to scored nodes. The
// protected asset is the source of protected_by and the target of monitors.
var controlRelationshipTypes = map[asset.RelationshipType]bool{
	asset.RelTypeProtectedBy: true,
	asset.RelTypeMonitors:    true,
}

// joinsPath reports whether a path can follow e: a movement relationship between
// two assets of the graph. Only such relationships are relationship data; a
// protection link, or a link to a deleted asset, leads nowhere.
func joinsPath(e asset.RelationshipEdge, nodeByID map[string]*asset.AssetNode) bool {
	return attackPathRelationshipTypes[e.Type] && e.SourceAssetID != e.TargetAssetID &&
		nodeByID[e.SourceAssetID] != nil && nodeByID[e.TargetAssetID] != nil
}

// startsPath reports whether a path may start at n: any internet-facing asset.
// One the organization excluded from scanning is a way in like any other; the
// exclusion is ours, not the attacker's.
func startsPath(n *asset.AssetNode) bool { return n.Exposure == string(asset.ExposurePublic) }

// isEntryPoint reports whether n is counted as an entry point: a start that is
// scanned. A start that is not is counted apart (EntryPointsNotScanned).
func isEntryPoint(n *asset.AssetNode) bool { return startsPath(n) && !n.NotScanned }

// pathStarts returns the assets paths start at, the entry points first, so of
// two equally short paths the one from an entry point is kept.
func pathStarts(nodes []asset.AssetNode) (starts []string, entryPoints int) {
	var notScanned []string
	for i := range nodes {
		switch {
		case isEntryPoint(&nodes[i]):
			starts = append(starts, nodes[i].ID)
		case startsPath(&nodes[i]):
			notScanned = append(notScanned, nodes[i].ID)
		}
	}
	return append(starts, notScanned...), len(starts)
}

// AssetPathScore holds the computed attack path score for a single asset.
type AssetPathScore struct {
	// AssetID is the UUID of the asset.
	AssetID string `json:"asset_id"`
	// Name is the human-readable name of the asset.
	Name string `json:"name"`
	// AssetType is the type of the asset (e.g., "host", "application").
	AssetType string `json:"asset_type"`
	// Exposure is the asset's configured exposure level.
	Exposure string `json:"exposure"`
	// Criticality is the asset's criticality level.
	Criticality string `json:"criticality"`
	// RiskScore is the asset-level risk score (1-10).
	RiskScore int `json:"risk_score"`
	// IsCrownJewel marks high-value target assets.
	IsCrownJewel bool `json:"is_crown_jewel"`
	// FindingCount is the number of open findings on this asset (closed and
	// dispositioned findings are not counted).
	FindingCount int `json:"finding_count"`

	// ReachableFrom is the count of distinct ways in that can reach this asset
	// following attack-path relationship types: entry points, and
	// internet-facing assets that are not scanned.
	ReachableFrom int `json:"reachable_from"`
	// ReachableFromNotScanned is how many of them are not scanned by the
	// organization's rule. 0 for a caller restricted to a data scope: they are
	// not told what a way in outside it is.
	ReachableFromNotScanned int `json:"reachable_from_not_scanned,omitempty"`
	// PathScore is the composite attack path score:
	//   (reachable_from * impact_weight) where impact_weight = risk_score * criticality_multiplier
	// Higher = more urgent to remediate.
	PathScore float64 `json:"path_score"`
	// IsEntryPoint is true when this asset is itself a public entry point.
	IsEntryPoint bool `json:"is_entry_point"`
	// IsProtected is true when the asset has at least one "protected_by" or "monitors" relationship.
	IsProtected bool `json:"is_protected"`
}

// PathSummary holds aggregate attack path metrics for the tenant.
type PathSummary struct {
	// TotalPaths is the total number of directed attack paths discovered
	// (entry point → reachable asset pairs).
	TotalPaths int `json:"total_paths"`
	// EntryPoints is the count of public-exposure assets that act as entry points,
	// also those that lead nowhere (the chain summary counts only the starts of chains).
	EntryPoints int `json:"entry_points"`
	// EntryPointsNotScanned is the count of public-exposure assets the
	// organization excluded from scanning: ways in that are no entry points.
	EntryPointsNotScanned int `json:"entry_points_not_scanned"`
	// ReachableAssets is the count of non-public assets reachable from at least one entry point.
	ReachableAssets int `json:"reachable_assets"`
	// MaxDepth is the longest BFS chain found.
	MaxDepth int `json:"max_depth"`
	// CriticalReachable is the count of critical/high assets reachable from entry points.
	CriticalReachable int `json:"critical_reachable"`
	// CrownJewelsAtRisk is the count of crown-jewel assets reachable from entry points.
	CrownJewelsAtRisk int `json:"crown_jewels_at_risk"`
	// HasRelationshipData indicates whether any relationship a path can follow joins two assets.
	HasRelationshipData bool `json:"has_relationship_data"`
}

// PathScoringResult is the full result returned by ComputeAttackPathScores.
type PathScoringResult struct {
	Summary PathSummary `json:"summary"`
	// TopAssets is the ranked list of assets by PathScore (descending), limited to 50.
	TopAssets []AssetPathScore `json:"top_assets"`

	// basis lets the summary be recomputed over a subset of the assets (a
	// restricted viewer); it is never serialized.
	basis *pathBasis
}

// pathBasis is what PathSummary was computed from: every scored asset (not
// just the top 50), the deepest chain reaching each asset and the assets that
// take part in a relationship a path can follow.
type pathBasis struct {
	all       []AssetPathScore
	depth     map[string]int
	edgeNodes map[string]bool
	// notScannedStarts are the ways in that are not scanned; no row has them.
	notScannedStarts []string
}

// attackPathTopN is the number of ranked assets an API response returns.
const attackPathTopN = 50

// criticalityMultiplier returns an impact multiplier for a criticality level.
func criticalityMultiplier(criticality string) float64 {
	switch criticality {
	case "critical":
		return 4.0
	case "high":
		return 3.0
	case "medium":
		return 2.0
	case "low":
		return 1.0
	default:
		return 1.0
	}
}

// ComputeAttackPathScores performs in-memory attack path analysis for the
// tenant. It:
//  1. Loads all assets (nodes) and relationships (edges)
//  2. Identifies public-exposure assets as entry points
//  3. Runs BFS from each entry point following attack-path edges
//  4. Counts how many entry points can reach each internal asset
//  5. Computes a composite PathScore from reachability + risk + criticality
//  6. Returns top 50 assets by PathScore + aggregate summary
func (s *SurfaceService) ComputeAttackPathScores(
	ctx context.Context,
	tenantID shared.ID,
	relRepo asset.RelationshipRepository,
) (*PathScoringResult, error) {
	// Step 1 — load nodes
	nodes, err := s.assetRepo.ListAllNodes(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("load nodes: %w", err)
	}

	// Step 2 — load edges
	edges, err := relRepo.ListAllEdges(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("load edges: %w", err)
	}

	// Build lookup maps
	nodeByID := make(map[string]*asset.AssetNode, len(nodes))
	for i := range nodes {
		nodeByID[nodes[i].ID] = &nodes[i]
	}

	// Build adjacency list (directed: source → targets) for attack-path edges
	adj := make(map[string][]string, len(nodes))
	// Track which assets are "protected"
	protected := make(map[string]bool)
	// Assets that a relationship a path can follow joins to another one.
	edgeNodes := make(map[string]bool)

	for _, e := range edges {
		// A relationship whose end is not a live asset (a deleted asset) is
		// ignored: it neither bridges a path nor marks a protected asset.
		if nodeByID[e.SourceAssetID] == nil || nodeByID[e.TargetAssetID] == nil {
			continue
		}
		if controlRelationshipTypes[e.Type] {
			// Direction follows relationship-types.yaml: "A protected_by B"
			// (A = website, B = the WAF) protects the SOURCE, while
			// "A monitors B" (A = the SIEM, B = the host) observes the TARGET.
			if e.Type == asset.RelTypeProtectedBy {
				protected[e.SourceAssetID] = true
			} else {
				protected[e.TargetAssetID] = true
			}
			continue
		}
		if joinsPath(e, nodeByID) {
			adj[e.SourceAssetID] = append(adj[e.SourceAssetID], e.TargetAssetID)
			edgeNodes[e.SourceAssetID], edgeNodes[e.TargetAssetID] = true, true
		}
	}

	// Step 3 — identify public entry points
	starts, entryPoints := pathStarts(nodes)

	// Step 4 — BFS from each entry point, counting reachability per node
	reachableFrom := make(map[string]int, len(nodes)) // assetID → count of ways in that can reach it
	fromNotScanned := map[string]int{}                // those of them that are not scanned
	maxDepth := 0
	nodeDepth := make(map[string]int, len(nodes))

	for si, ep := range starts {
		visited := make(map[string]bool)
		visited[ep] = true
		queue := []struct {
			id    string
			depth int
		}{{ep, 0}}

		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]

			if cur.depth > maxDepth && !nodeByID[cur.id].NotScanned {
				maxDepth = cur.depth
			}

			for _, neighborID := range adj[cur.id] {
				if visited[neighborID] {
					continue
				}
				visited[neighborID] = true
				if cur.depth+1 > nodeDepth[neighborID] {
					nodeDepth[neighborID] = cur.depth + 1
				}
				// Only count non-public assets as "reachable internal assets"
				if n, ok := nodeByID[neighborID]; ok && n.Exposure != "public" {
					reachableFrom[neighborID]++
					if si >= entryPoints {
						fromNotScanned[neighborID]++
					}
				}
				queue = append(queue, struct {
					id    string
					depth int
				}{neighborID, cur.depth + 1})
			}
		}
	}

	// Step 5 — compute scores and build result
	totalPaths := 0
	reachableSet := make(map[string]bool)
	criticalReachable := 0
	crownJewelsAtRisk := 0

	scored := make([]AssetPathScore, 0, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		if n.NotScanned {
			continue // a step on the way, never a row or a figure
		}
		rc := reachableFrom[n.ID]
		isEntry := isEntryPoint(n)

		if rc > 0 {
			reachableSet[n.ID] = true
			totalPaths += rc
			if n.Criticality == "critical" || n.Criticality == "high" {
				criticalReachable++
			}
		}
		// A crown jewel is at risk when something can reach it (rc > 0) OR when
		// it is ITSELF a public entry point — a directly internet-exposed crown
		// jewel is the most at-risk case, yet BFS gives it rc=0 (a node is never
		// its own neighbor and only non-public reached nodes get an rc). Using
		// the same "public" predicate as entry-point detection keeps this in
		// agreement with the exposure-chain builder, which counts length-0
		// targets. The single per-node check means no double-counting.
		if n.IsCrownJewel && (rc > 0 || isEntry) {
			crownJewelsAtRisk++
		}

		riskScore := n.RiskScore
		if riskScore == 0 {
			riskScore = 5 // default mid-range when not set
		}

		pathScore := float64(rc) * float64(riskScore) * criticalityMultiplier(n.Criticality)
		if n.FindingCount > 0 {
			// Boost path score proportional to number of open findings
			pathScore += float64(n.FindingCount) * 0.5
		}

		scored = append(scored, AssetPathScore{
			AssetID:                 n.ID,
			Name:                    n.Name,
			AssetType:               n.AssetType,
			Exposure:                n.Exposure,
			Criticality:             n.Criticality,
			RiskScore:               n.RiskScore,
			IsCrownJewel:            n.IsCrownJewel,
			FindingCount:            n.FindingCount,
			ReachableFrom:           rc,
			ReachableFromNotScanned: fromNotScanned[n.ID],
			PathScore:               pathScore,
			IsEntryPoint:            isEntry,
			IsProtected:             protected[n.ID],
		})
	}

	// Sort by PathScore descending, then by ReachableFrom, then by name for stability
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].PathScore != scored[j].PathScore {
			return scored[i].PathScore > scored[j].PathScore
		}
		if scored[i].ReachableFrom != scored[j].ReachableFrom {
			return scored[i].ReachableFrom > scored[j].ReachableFrom
		}
		return scored[i].Name < scored[j].Name
	})

	all := scored
	if len(scored) > attackPathTopN {
		scored = scored[:attackPathTopN]
	}

	summary := PathSummary{
		TotalPaths:            totalPaths,
		EntryPoints:           entryPoints,
		EntryPointsNotScanned: len(starts) - entryPoints,
		ReachableAssets:       len(reachableSet),
		MaxDepth:              maxDepth,
		CriticalReachable:     criticalReachable,
		CrownJewelsAtRisk:     crownJewelsAtRisk,
		HasRelationshipData:   len(edgeNodes) > 0,
	}

	return &PathScoringResult{
		Summary:   summary,
		TopAssets: scored,
		basis:     &pathBasis{all: all, depth: nodeDepth, edgeNodes: edgeNodes, notScannedStarts: starts[entryPoints:]},
	}, nil
}
