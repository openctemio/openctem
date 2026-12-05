package controller

// Domain membership of assets (docs/architecture/asset-domain-membership.md):
// asset-domain-membership drains the queue that database triggers fill on
// every asset and edge change, so the findings asset_domain filter reads
// current keys.

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/openctemio/openctem/server/pkg/domain/assetdomain"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// assetDomainMetrics is the namespace and subsystem of the worker's metrics.
const (
	assetDomainMetricsNamespace = "openctem"
	assetDomainMetricsSubsystem = "asset_domain"
	assetDomainQueueDepthName   = "queue_depth"
)

var (
	assetDomainQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: assetDomainMetricsNamespace, Subsystem: assetDomainMetricsSubsystem, Name: assetDomainQueueDepthName,
		Help: "Assets waiting for their domain membership to be recomputed",
	})
	assetDomainRefreshed = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: assetDomainMetricsNamespace, Subsystem: assetDomainMetricsSubsystem, Name: "refreshed_total",
		Help: "Assets whose domain membership was recomputed",
	})
)

// AssetDomainQueue is the membership store the controller drives.
type AssetDomainQueue interface {
	ProcessQueue(ctx context.Context, limit int, bound time.Duration) (assetdomain.QueueResult, error)
	DeferHead(ctx context.Context, delay time.Duration) (tenantID, assetID string, ok bool, err error)
	QueueDepth(ctx context.Context) (int64, error)
}

// assetDomainBatch is the queued assets one batch claims.
const assetDomainBatch = 500

// AssetDomainMembershipController drains the membership queue.
type AssetDomainMembershipController struct {
	q        AssetDomainQueue
	interval time.Duration
	budget   time.Duration
	drainer  *boundedQueue
}

// NewAssetDomainMembershipController creates the controller; interval 0 = 10s.
func NewAssetDomainMembershipController(q AssetDomainQueue, interval time.Duration, log *logger.Logger) *AssetDomainMembershipController {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	return &AssetDomainMembershipController{q: q, interval: interval, budget: interval * 3 / 4,
		drainer: newBoundedQueue("asset-domain-membership", assetDomainBatch, log)}
}

// Name returns the controller name.
func (c *AssetDomainMembershipController) Name() string { return "asset-domain-membership" }

// Interval returns the reconciliation interval.
func (c *AssetDomainMembershipController) Interval() time.Duration { return c.interval }

// Reconcile processes batches until nothing is due or the budget is spent.
// Claims skip locked rows, so replicas may run it side by side. Every batch
// ends within the budget, below the tick's deadline (boundedQueue).
func (c *AssetDomainMembershipController) Reconcile(ctx context.Context) (int, error) {
	total, err := c.drainer.drain(ctx, time.Now().Add(c.budget),
		func(ctx context.Context, limit int, bound time.Duration) (int, int, error) {
			res, err := c.q.ProcessQueue(ctx, limit, bound)
			assetDomainRefreshed.Add(float64(res.Refreshed))
			return res.Claimed, res.Refreshed, err
		}, c.q.DeferHead)
	if err != nil {
		return total, err
	}
	if n, err := c.q.QueueDepth(ctx); err == nil {
		assetDomainQueueDepth.Set(float64(n))
	}
	return total, nil
}
