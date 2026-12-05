package controller

// Edge sync (docs/architecture/external-asm-sync.md): settles each edge
// link's finished relay job and queues the next one when due (every 15
// minutes per link, ±20 %). Each link carries its tenant. The controller is
// exclusive (one replica at a time), and the service still claims a link's
// next sync with a compare-and-set, so a link is never queued twice.

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// EdgeLinkLister lists the links due for a pass.
type EdgeLinkLister interface {
	ListDue(ctx context.Context, now time.Time, limit int) ([]*edgelink.Link, error)
}

// EdgeSyncer runs one pass over a link.
type EdgeSyncer interface {
	ScheduledSync(ctx context.Context, l *edgelink.Link) (bool, error)
}

// EdgeSyncController drives edge links.
type EdgeSyncController struct {
	links    EdgeLinkLister
	syncer   EdgeSyncer
	interval time.Duration
	batch    int
	logger   *logger.Logger
}

// NewEdgeSyncController creates the controller.
func NewEdgeSyncController(links EdgeLinkLister, syncer EdgeSyncer, log *logger.Logger) *EdgeSyncController {
	return &EdgeSyncController{links: links, syncer: syncer, interval: time.Minute, batch: 200,
		logger: log.With("controller", "edge-sync")}
}

// Name returns the controller name.
func (c *EdgeSyncController) Name() string { return "edge-sync" }

// Exclusive: settling a finished job applies its pages once; with several
// API replicas only the lease holder runs a pass.
func (c *EdgeSyncController) Exclusive() bool { return true }

// Interval returns how often the controller runs.
func (c *EdgeSyncController) Interval() time.Duration { return c.interval }

// Reconcile runs one pass over the due links.
func (c *EdgeSyncController) Reconcile(ctx context.Context) (int, error) {
	links, err := c.links.ListDue(ctx, time.Now().UTC(), c.batch)
	if err != nil {
		return 0, err
	}
	queued := 0
	var firstErr error
	for _, l := range links {
		if ctx.Err() != nil {
			return queued, ctx.Err()
		}
		ok, err := c.syncer.ScheduledSync(ctx, l)
		if err != nil {
			c.logger.Warn("edge sync pass failed", "edge_link_id", l.ID.String(), "tenant_id", l.TenantID.String(),
				"error", logger.SanitizeError(err))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if ok {
			queued++
		}
	}
	return queued, firstErr
}
