package controller

// Inventory health (docs/architecture/inventory-health.md): asset-health
// refreshes each tenant's asset_health_facts in id-ordered batches, a tenant
// at most every assetHealthMaxAge. A refresh cut off by the tick's budget
// resumes from its stored cursor on the next tick. Batches are idempotent,
// so replicas running it side by side only repeat work.

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// assetHealthMaxAge is how old a tenant's facts may get before a refresh.
	assetHealthMaxAge = 15 * time.Minute
	// assetHealthBatchSize is the assets one batch recomputes.
	assetHealthBatchSize = 2000
	// assetHealthTenantsPerTick caps the tenants one tick picks.
	assetHealthTenantsPerTick = 20
)

var assetHealthAssets = promauto.NewCounter(prometheus.CounterOpts{
	Namespace: assetDomainMetricsNamespace, Subsystem: "asset_health", Name: "assets_refreshed_total",
	Help: "Assets whose inventory health facts were recomputed",
})

// AssetHealthStore is the facts store the controller drives.
type AssetHealthStore interface {
	DueTenants(ctx context.Context, maxAge time.Duration, limit int) ([]string, error)
	// RefreshBatch recomputes the tenant's next range of at most limit
	// assets and returns how many the range held.
	RefreshBatch(ctx context.Context, tenantID string, limit int) (int, error)
}

// AssetHealthController refreshes the inventory health facts.
type AssetHealthController struct {
	store    AssetHealthStore
	interval time.Duration
	budget   time.Duration
	log      *logger.Logger
}

// NewAssetHealthController creates the controller; interval 0 = 1 minute.
func NewAssetHealthController(store AssetHealthStore, interval time.Duration, log *logger.Logger) *AssetHealthController {
	if interval <= 0 {
		interval = time.Minute
	}
	return &AssetHealthController{store: store, interval: interval, budget: interval * 3 / 4, log: log}
}

// Name returns the controller name.
func (c *AssetHealthController) Name() string { return "asset-health" }

// Interval returns the reconciliation interval.
func (c *AssetHealthController) Interval() time.Duration { return c.interval }

// Reconcile refreshes due tenants, batch by batch, until none is due or the
// budget is spent. Returns the assets recomputed.
func (c *AssetHealthController) Reconcile(ctx context.Context) (int, error) {
	deadline := time.Now().Add(c.budget)
	tenants, err := c.store.DueTenants(ctx, assetHealthMaxAge, assetHealthTenantsPerTick)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, t := range tenants {
		for {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			if time.Now().After(deadline) {
				return total, nil
			}
			seen, err := c.store.RefreshBatch(ctx, t, assetHealthBatchSize)
			if err != nil {
				// One tenant's failure does not stop the others; the
				// cursor stays, so it resumes on the next tick.
				if c.log != nil {
					c.log.Warn("asset health batch failed", "tenant_id", t, "error", err)
				}
				break
			}
			total += seen
			assetHealthAssets.Add(float64(seen))
			if seen < assetHealthBatchSize {
				break
			}
		}
	}
	return total, nil
}
