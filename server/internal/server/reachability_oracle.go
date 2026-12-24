package server

import (
	"context"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// reachabilityOracle bridges the attack-surface exposure-chain graph to the
// priority classifier (close-the-loop): it returns the set of asset IDs sitting
// on a validated internet→KEV/crown-jewel attack path — the entry points, hops,
// and targets of the exposure chains. Feeding this into classification makes an
// internal asset on such a path count as "reachable", so the exposure-chain
// engine actually drives prioritization instead of being display-only.
//
// The chains behind the set are the full, uncapped result, cached per tenant by
// the surface service (shared with the API and threat models); the derived set
// is cached here with a short TTL since classification runs per finding.
type reachabilityOracle struct {
	surface *attack.SurfaceService
	ttl     time.Duration
	mu      sync.Mutex
	cache   map[string]reachEntry
}

type reachEntry struct {
	// shared comes from the chains everybody with the assets may see, all from
	// every chain, those to an asset with only a pentest finding included.
	shared, all map[string]bool
	exp         time.Time
}

func newReachabilityOracle(surface *attack.SurfaceService, ttl time.Duration) *reachabilityOracle {
	return &reachabilityOracle{surface: surface, ttl: ttl, cache: make(map[string]reachEntry)}
}

// ReachableFromPublic returns the tenant's attack-path-reachable asset set,
// cached for ttl. A priority is stored once and shown to everybody who sees the
// finding, so a path that exists only because of a pentest finding is left out:
// "reachable" on another finding would tell that the pentest found something.
func (o *reachabilityOracle) ReachableFromPublic(ctx context.Context, tenantID shared.ID) (map[string]bool, error) {
	e, err := o.entry(ctx, tenantID)
	return e.shared, err
}

// ReachableForPentest is the set for the priority of a pentest finding, which
// only the members of its campaign see: every chain counts.
func (o *reachabilityOracle) ReachableForPentest(ctx context.Context, tenantID shared.ID) (map[string]bool, error) {
	e, err := o.entry(ctx, tenantID)
	return e.all, err
}

func (o *reachabilityOracle) entry(ctx context.Context, tenantID shared.ID) (reachEntry, error) {
	key := tenantID.String()
	now := time.Now()

	o.mu.Lock()
	e, ok := o.cache[key]
	o.mu.Unlock()
	if ok && now.Before(e.exp) {
		return e, nil
	}

	all, err := o.surface.GetExposureChains(ctx, tenantID)
	if err != nil {
		return reachEntry{}, err
	}
	visible, err := o.surface.SharedExposureChains(ctx, tenantID)
	if err != nil {
		return reachEntry{}, err
	}
	e = reachEntry{shared: assetsOnChains(visible), all: assetsOnChains(all), exp: now.Add(o.ttl)}

	o.mu.Lock()
	o.cache[key] = e
	o.mu.Unlock()
	return e, nil
}

// assetsOnChains is every entry point, step and target of the chains.
func assetsOnChains(res *attack.ExposureChainResult) map[string]bool {
	set := make(map[string]bool)
	for i := range res.Chains {
		c := &res.Chains[i]
		if c.EntryPointID != "" {
			set[c.EntryPointID] = true
		}
		if c.TargetID != "" {
			set[c.TargetID] = true
		}
		for _, h := range c.Hops {
			if h.AssetID != "" {
				set[h.AssetID] = true
			}
		}
	}
	return set
}
