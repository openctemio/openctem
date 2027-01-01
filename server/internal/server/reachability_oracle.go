package server

import (
	"context"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// reachabilityOracle bridges the attack-surface exposure-chain graph to the
// priority classifier (close-the-loop): it returns the set of asset IDs sitting
// on a possible internet→KEV/crown-jewel attack path (nothing on it is tested):
// the entry points, hops, and targets of the exposure chains. Feeding this into
// classification makes an internal asset on such a path count as "reachable",
// so the exposure-chain engine actually drives prioritization instead of being
// display-only.
//
// The chains behind the set are the full, uncapped result, cached per tenant by
// the surface service (shared with the API and threat models); the derived set
// is cached here with a short TTL since classification runs per finding.
type reachabilityOracle struct {
	surface *attack.SurfaceService
	ttl     time.Duration
	now     func() time.Time
	logger  *logger.Logger
	mu      sync.Mutex
	cache   map[string]reachEntry
}

const (
	// slowReachabilityFailure: a lookup that took this long to fail is not
	// repeated for reachabilityPause. A quick failure costs little to repeat.
	slowReachabilityFailure = 5 * time.Second
	// reachabilityPause keeps a tenant whose graph is too large for the time
	// limit from spending that limit in every run of the priority queue.
	reachabilityPause = 5 * time.Minute
)

type reachEntry struct {
	// shared comes from the chains everybody with the assets may see, all from
	// every chain, those to an asset with only a pentest finding included.
	shared, all map[string]bool
	exp         time.Time
	// err is set when the lookup failed and nothing older is known.
	err error
}

func newReachabilityOracle(surface *attack.SurfaceService, ttl time.Duration, log *logger.Logger) *reachabilityOracle {
	return &reachabilityOracle{surface: surface, ttl: ttl, now: time.Now, logger: log, cache: make(map[string]reachEntry)}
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

// entry returns the tenant's sets. While a slow failure is remembered it
// answers with the last known sets, or with the error when there are none.
func (o *reachabilityOracle) entry(ctx context.Context, tenantID shared.ID) (reachEntry, error) {
	key := tenantID.String()
	start := o.now()

	o.mu.Lock()
	old, ok := o.cache[key]
	o.mu.Unlock()
	if ok && start.Before(old.exp) {
		return old, old.err
	}

	e, err := o.compute(ctx, tenantID)
	end := o.now()
	switch {
	case err == nil:
		e.exp = end.Add(o.ttl)
	case end.Sub(start) < slowReachabilityFailure:
		return reachEntry{}, err
	default:
		e = old
		e.exp = end.Add(reachabilityPause)
		if e.shared == nil {
			// This run returns, and its caller logs, the cause itself.
			e.err = finding.ErrReachabilityPaused
		}
	}

	o.mu.Lock()
	o.cache[key] = e
	o.mu.Unlock()
	if err != nil && e.err == nil {
		o.logger.Warn("attack-path reachability lookup failed; the last known result stays in use",
			"tenant_id", key, "error", err.Error())
		return e, nil
	}
	return e, err
}

func (o *reachabilityOracle) compute(ctx context.Context, tenantID shared.ID) (reachEntry, error) {
	all, err := o.surface.GetExposureChains(ctx, tenantID)
	if err != nil {
		return reachEntry{}, err
	}
	visible, err := o.surface.SharedExposureChains(ctx, tenantID)
	if err != nil {
		return reachEntry{}, err
	}
	return reachEntry{shared: assetsOnChains(visible), all: assetsOnChains(all)}, nil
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
