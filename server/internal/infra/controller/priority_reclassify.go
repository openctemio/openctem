package controller

// Finding-priority recompute (docs/architecture/scoring-versions.md).
//
// Producers (control changes, attribution, AI triage, threat intel) and
// database triggers (new findings, reopen, severity, asset context, tenant
// scoring settings) queue assets in the durable finding_priority_queue. The
// finding-priority worker claims them tenant-fair and recomputes the
// priority class and SLA deadline of their OPEN findings; closed findings are
// never touched. The reconcile queues findings whose scoring version is
// stale (a new model or settings) at once and everything else once a day.

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ReclassifyReasonKind enumerates why assets were queued.
type ReclassifyReasonKind string

const (
	ReasonControlChange ReclassifyReasonKind = "control_change"
	ReasonAssetChange   ReclassifyReasonKind = "asset_change"
)

// ReclassifyRequest describes assets whose open findings need a new
// priority. AssetIDs empty = every asset of the tenant with an open finding.
type ReclassifyRequest struct {
	TenantID shared.ID
	Reason   ReclassifyReasonKind
	AssetIDs []shared.ID
}

// ReclassifyQueue accepts reclassify requests.
type ReclassifyQueue interface {
	Enqueue(ctx context.Context, req ReclassifyRequest) error
}

var (
	findingPriorityQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "openctem", Subsystem: "finding_priority", Name: "queue_depth",
		Help: "Assets whose open findings wait for a priority recompute",
	})
	findingPriorityQueueOldest = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "openctem", Subsystem: "finding_priority", Name: "queue_oldest_seconds",
		Help: "Age of the oldest due asset in the finding-priority queue",
	})
	findingPriorityChecked = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "openctem", Subsystem: "finding_priority", Name: "checked_total",
		Help: "Open findings whose priority was recomputed",
	})
	findingPriorityChanged = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "openctem", Subsystem: "finding_priority", Name: "changed_total",
		Help: "Findings whose priority class changed",
	})
)

// FindingPriorityProcessor is the worker's view of the reclassifier.
type FindingPriorityProcessor interface {
	ProcessQueue(ctx context.Context, limit, perTenant int, startUntil time.Time) (scoring.QueueResult, error)
	QueueStats(ctx context.Context) (scoring.QueueStats, error)
	EnqueueReconcile(ctx context.Context, delay time.Duration) (int64, error)
}

// FindingPriorityController drains the finding-priority queue.
type FindingPriorityController struct {
	svc       FindingPriorityProcessor
	interval  time.Duration
	batch     int
	perTenant int
	// budget bounds one Reconcile so a large backlog cannot pin a tick.
	budget time.Duration
}

// NewFindingPriorityController builds the worker; interval <= 0 means 10 s.
func NewFindingPriorityController(svc FindingPriorityProcessor, interval time.Duration, batch, perTenant int) *FindingPriorityController {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	if batch <= 0 {
		batch = 200
	}
	if perTenant <= 0 {
		perTenant = 50
	}
	return &FindingPriorityController{svc: svc, interval: interval, batch: batch, perTenant: perTenant, budget: interval * 3 / 4}
}

// Name returns the controller name.
func (c *FindingPriorityController) Name() string { return "finding-priority" }

// Interval returns how often the queue is drained.
func (c *FindingPriorityController) Interval() time.Duration { return c.interval }

// findingPriorityRunLimit bounds one run. Assets are started only within the
// budget (7.5 s of a 10 s tick); the rest is for the asset started last. An
// ordinary pass starts from the first finding when it is cut off, so the limit
// has room for the largest asset (91,203 open findings take 2 to 3 minutes, up
// to 8 when a settings change makes every one of them stale). A pass of a new
// model does not use it: it stops with the budget and goes on in the next run.
const findingPriorityRunLimit = 10 * time.Minute

// ReconcileTimeout is longer than the interval: with the interval as the
// limit, an asset that takes longer than one tick was cut off on every run.
func (c *FindingPriorityController) ReconcileTimeout() time.Duration {
	return max(findingPriorityRunLimit, c.interval)
}

// Reconcile drains due rows until the queue is empty or the budget is spent.
func (c *FindingPriorityController) Reconcile(ctx context.Context) (int, error) {
	deadline := time.Now().Add(c.budget)
	total := 0
	var lastErr error
	for {
		res, err := c.svc.ProcessQueue(ctx, c.batch, c.perTenant, deadline)
		total += res.Checked
		findingPriorityChecked.Add(float64(res.Checked))
		findingPriorityChanged.Add(float64(res.Changed))
		if err != nil {
			lastErr = err
		}
		// Fewer than one tenant's share: every tenant's due assets were
		// claimed. A full batch is no sign of more work, because one tenant
		// alone never fills it. A claim in which nothing succeeded waits for
		// the next run.
		if res.Claimed < min(c.perTenant, c.batch) || (err != nil && res.Checked == 0) ||
			time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
	}
	if stats, err := c.svc.QueueStats(ctx); err == nil {
		findingPriorityQueueDepth.Set(float64(stats.Depth))
		findingPriorityQueueOldest.Set(stats.OldestAge.Seconds())
	}
	return total, lastErr
}

// FindingPriorityReconcileController queues stale findings at once and every
// other open finding behind the event-driven rows, once a day and at start-up.
// It is the safety net for inputs no trigger watches (attack-path
// reachability, the threat model) and for a crashed pass.
type FindingPriorityReconcileController struct {
	svc      FindingPriorityProcessor
	interval time.Duration
}

// findingPriorityReconcileDelay puts the daily full pass behind events.
const findingPriorityReconcileDelay = 10 * time.Minute

// NewFindingPriorityReconcileController builds the reconcile; interval <= 0
// means daily.
func NewFindingPriorityReconcileController(svc FindingPriorityProcessor, interval time.Duration) *FindingPriorityReconcileController {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	return &FindingPriorityReconcileController{svc: svc, interval: interval}
}

// Name returns the controller name.
func (c *FindingPriorityReconcileController) Name() string { return "finding-priority-reconcile" }

// Interval returns the reconcile period.
func (c *FindingPriorityReconcileController) Interval() time.Duration { return c.interval }

// Exclusive runs it on one replica at a time.
func (c *FindingPriorityReconcileController) Exclusive() bool { return true }

// Reconcile queues the work.
func (c *FindingPriorityReconcileController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.svc.EnqueueReconcile(ctx, findingPriorityReconcileDelay)
	return int(n), err
}
