package controller

// Open ports of assets (docs/architecture/asset-ports.md): asset-ports
// drains the queue that database triggers fill on every port, address and
// edge change, so the asset list's port and service filters read current
// rows.

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/openctemio/openctem/server/pkg/domain/assetport"
	"github.com/openctemio/openctem/server/pkg/logger"
)

var (
	assetPortQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: assetDomainMetricsNamespace, Subsystem: "asset_ports", Name: assetDomainQueueDepthName,
		Help: "Assets waiting for their open ports to be recomputed",
	})
	assetPortRefreshed = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: assetDomainMetricsNamespace, Subsystem: "asset_ports", Name: "refreshed_total",
		Help: "Assets whose open ports were recomputed",
	})
)

// AssetPortQueue is the store the controller drives.
type AssetPortQueue interface {
	ProcessQueue(ctx context.Context, limit int, bound time.Duration) (assetport.QueueResult, error)
	DeferHead(ctx context.Context, delay time.Duration) (tenantID, assetID string, ok bool, err error)
	QueueDepth(ctx context.Context) (int64, error)
}

// assetPortBatch is the queued assets one batch claims.
const assetPortBatch = 500

// AssetPortsController drains the asset ports queue.
type AssetPortsController struct {
	q        AssetPortQueue
	interval time.Duration
	budget   time.Duration
	drainer  *boundedQueue
}

// NewAssetPortsController creates the controller; interval 0 = 10s.
func NewAssetPortsController(q AssetPortQueue, interval time.Duration, log *logger.Logger) *AssetPortsController {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	return &AssetPortsController{q: q, interval: interval, budget: interval * 3 / 4,
		drainer: newBoundedQueue("asset-ports", assetPortBatch, log)}
}

// Name returns the controller name.
func (c *AssetPortsController) Name() string { return "asset-ports" }

// Interval returns the reconciliation interval.
func (c *AssetPortsController) Interval() time.Duration { return c.interval }

// Reconcile processes batches until nothing is due or the budget is spent.
// Claims skip locked rows, so replicas may run it side by side. Every batch
// ends within the budget, below the tick's deadline (boundedQueue).
func (c *AssetPortsController) Reconcile(ctx context.Context) (int, error) {
	total, err := c.drainer.drain(ctx, time.Now().Add(c.budget),
		func(ctx context.Context, limit int, bound time.Duration) (int, int, error) {
			res, err := c.q.ProcessQueue(ctx, limit, bound)
			assetPortRefreshed.Add(float64(res.Refreshed))
			return res.Claimed, res.Refreshed, err
		}, c.q.DeferHead)
	if err != nil {
		return total, err
	}
	if n, err := c.q.QueueDepth(ctx); err == nil {
		assetPortQueueDepth.Set(float64(n))
	}
	return total, nil
}
