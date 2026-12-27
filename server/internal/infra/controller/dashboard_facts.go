package controller

// Dashboard facts upkeep (docs/architecture/dashboards.md, "Facts
// maintainer"). Two leased controllers, so a long rebuild never delays the
// change queue:
//
//   - dashboard-facts (every 30 s): drains the dirty-asset queue, tenants in
//     round-robin with a time slice each, so one busy tenant cannot starve
//     the others; a tenant that waits alone gets the whole tick. Four lanes
//     work on a tenant at once, each on assets of its own. Each claim
//     recomputes the marked assets and deletes exactly the claimed rows in
//     one transaction.
//   - dashboard-facts-reconcile (every minute): full runs, resumable across
//     ticks (first build of a tenant, a requested "Rebuild dashboard data",
//     the nightly reconciliation that counts drift), the daily age-band
//     marking, and the F2 partitions (create ahead, drop past the 13-month
//     window).

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/dashboardfact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// DashboardFactQueueStore is the storage of the queue controller
// (*postgres.DashboardFactsRepository).
type DashboardFactQueueStore interface {
	TenantsWithDirtyForPlatform(ctx context.Context, limit int) ([]shared.ID, error)
	ProcessDirty(ctx context.Context, tenantID shared.ID, c dashboardfact.DirtyClaim, bound time.Duration) (dashboardfact.DirtyBatch, error)
	ParkDirty(ctx context.Context, tenantID, assetID shared.ID, reason string) (dashboardfact.ParkedAsset, bool, error)
	OldestDirtyAsset(ctx context.Context, tenantID shared.ID, c dashboardfact.DirtyClaim) (shared.ID, bool, error)
	QueueStatsForPlatform(ctx context.Context) (dashboardfact.QueueStats, error)
}

const (
	dashboardFactsInterval = 30 * time.Second
	dashboardFactsBudget   = 25 * time.Second
	dashboardFactsSlice    = 5 * time.Second
	dashboardFactsClaim    = 500
	// dashboardFactsLanes: how many assets of a tenant are recomputed at
	// once, each on a database connection of its own.
	dashboardFactsLanes      = 4
	dashboardFactsMaxTenants = 10000
	// dashboardFactsBatchBound bounds one claim (statement timeout). It and
	// the budget stay below the tick's context timeout (the interval), so a
	// claim that runs out of time is stopped by the database as a timeout
	// and handled here, never canceled with the tick.
	dashboardFactsBatchBound = 5 * time.Second
	// dashboardFactsMinBound: no claim starts with less time left.
	dashboardFactsMinBound = time.Second
)

// DashboardFactsController drains the dashboard fact change queue.
//
// A claim that stops at its bound is rolled back, so claiming the same rows
// again would stop again forever. Instead the tenant's claim size drops to a
// quarter (500, 125, 31, 7, 1) and doubles back after each claim that
// finishes; when a claim of one row stops, that row's asset is parked: its
// marks leave the queue, the rest drains, and the reconcile controller
// retries the asset on its own with a longer bound. Each lane has a claim
// size of its own.
type DashboardFactsController struct {
	store  DashboardFactQueueStore
	claim  int
	lanes  int
	budget time.Duration
	slice  time.Duration
	bound  time.Duration
	// claims holds the reduced claim size of the lanes whose claims stopped
	// at their bound; a lane at the full size has no entry.
	mu     sync.Mutex
	claims map[factLane]int
	// last is the tenant served last; the next tick starts after it.
	last   shared.ID
	now    func() time.Time
	logger *logger.Logger
}

// factLane is one lane of a tenant's queue.
type factLane struct {
	tenant shared.ID
	lane   int
}

// NewDashboardFactsController creates the queue controller.
func NewDashboardFactsController(store DashboardFactQueueStore, log *logger.Logger) *DashboardFactsController {
	if log == nil {
		log = logger.NewNop()
	}
	return &DashboardFactsController{
		store: store, claim: dashboardFactsClaim, lanes: dashboardFactsLanes, budget: dashboardFactsBudget,
		slice: dashboardFactsSlice, bound: dashboardFactsBatchBound, claims: map[factLane]int{}, now: time.Now, logger: log,
	}
}

// Name returns the controller name.
func (c *DashboardFactsController) Name() string { return "dashboard-facts" }

// Interval returns the reconciliation interval.
func (c *DashboardFactsController) Interval() time.Duration { return dashboardFactsInterval }

// Exclusive: one replica drains the queue at a time.
func (c *DashboardFactsController) Exclusive() bool { return true }

// Reconcile drains the queue within the tick budget and returns the number
// of change marks processed.
func (c *DashboardFactsController) Reconcile(ctx context.Context) (int, error) {
	defer c.publishQueueStats(ctx)
	tenants, err := c.store.TenantsWithDirtyForPlatform(ctx, dashboardFactsMaxTenants)
	if err != nil {
		return 0, err
	}
	c.forgetClaims(tenants)
	deadline := c.now().Add(c.budget)
	processed := 0
	var failed []error
	queue := rotateAfter(tenants, c.last)
	for len(queue) > 0 && ctx.Err() == nil && deadline.Sub(c.now()) >= dashboardFactsMinBound {
		tid := queue[0]
		queue = queue[1:]
		until := deadline
		if len(queue) > 0 {
			until = minTime(c.now().Add(c.slice), deadline)
		}
		n, more, drainErr := c.drainTenant(ctx, tid, until, deadline)
		processed += n
		c.last = tid
		if drainErr != nil {
			// One tenant's failure must not stop the others; it is reported
			// as the tick's error after the loop.
			c.logger.Error("dashboard facts: processing changes failed", "tenant_id", tid.String(), "error", drainErr)
			failed = append(failed, drainErr)
		} else if more {
			queue = append(queue, tid)
		}
	}
	return processed, errors.Join(failed...)
}

// drainTenant drains the lanes of one tenant at once until its queue is empty
// or its turn ends (more = true).
func (c *DashboardFactsController) drainTenant(ctx context.Context, tid shared.ID, until, deadline time.Time) (processed int, more bool, err error) {
	type result struct {
		n    int
		more bool
		err  error
	}
	results := make([]result, c.lanes)
	var wg sync.WaitGroup
	for lane := range results {
		wg.Go(func() {
			r := &results[lane]
			r.n, r.more, r.err = c.drainLane(ctx, factLane{tid, lane}, until, deadline)
		})
	}
	wg.Wait()
	var failed []error
	for _, r := range results {
		processed += r.n
		more = more || r.more
		if r.err != nil {
			failed = append(failed, r.err)
		}
	}
	return processed, more, errors.Join(failed...)
}

// drainLane claims batches of one lane until it is empty or the turn ends. A
// claim starts only with at least dashboardFactsMinBound left before deadline
// and is bounded by the time left, so it never outlives the tick.
func (c *DashboardFactsController) drainLane(ctx context.Context, l factLane, until, deadline time.Time) (processed int, more bool, err error) {
	for ctx.Err() == nil {
		now := c.now()
		if !now.Before(until) {
			return processed, true, nil
		}
		bound := min(c.bound, deadline.Sub(now))
		if bound < dashboardFactsMinBound {
			return processed, true, nil
		}
		claim := dashboardfact.DirtyClaim{Limit: c.claimOf(l), Lane: l.lane, Lanes: c.lanes}
		b, err := c.store.ProcessDirty(ctx, l.tenant, claim, bound)
		if be, ok := dashboardfact.AsBound(err); ok {
			metrics.DashboardFactBatchStopsTotal.WithLabelValues(be.Reason).Inc()
			if err := c.stopped(ctx, l, claim, be.Reason); err != nil {
				return processed, false, err
			}
			continue
		}
		if err != nil {
			return processed, false, err
		}
		if b.Claimed == 0 {
			return processed, false, nil
		}
		c.finished(l, claim.Limit)
		processed += b.Claimed
		if !b.OldestMarkedAt.IsZero() {
			metrics.DashboardFactLagSeconds.Observe(max(c.now().Sub(b.OldestMarkedAt).Seconds(), 0))
		}
		if b.Claimed < claim.Limit && !b.More {
			return processed, false, nil
		}
	}
	return processed, true, nil
}

// stopped handles a claim that stopped at its bound: a larger claim is cut to
// a quarter; a claim of one parks its asset.
func (c *DashboardFactsController) stopped(ctx context.Context, l factLane, claim dashboardfact.DirtyClaim, reason string) error {
	if claim.Limit > 1 {
		next := max(claim.Limit/4, 1)
		c.mu.Lock()
		c.claims[l] = next
		c.mu.Unlock()
		c.logger.Warn("dashboard facts: change batch stopped at its bound, claiming fewer",
			"tenant_id", l.tenant.String(), "claim", claim.Limit, "next_claim", next, "reason", reason)
		return nil
	}
	asset, ok, err := c.store.OldestDirtyAsset(ctx, l.tenant, claim)
	if err != nil || !ok {
		return err
	}
	p, ok, err := c.store.ParkDirty(ctx, l.tenant, asset, reason)
	if err != nil {
		return err
	}
	if ok {
		metrics.DashboardFactParksTotal.WithLabelValues(reason).Inc()
		c.logger.Warn("dashboard facts: asset parked, its changes are retried on their own",
			"tenant_id", l.tenant.String(), "asset_id", p.AssetID.String(), "attempts", p.Attempts,
			"retry_after", p.RetryAfter, "reason", reason)
	}
	return nil
}

// finished grows a reduced claim back (doubling) after a claim finished.
func (c *DashboardFactsController) finished(l factLane, claim int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, reduced := c.claims[l]; !reduced {
		return
	}
	if next := claim * 2; next < c.claim {
		c.claims[l] = next
		return
	}
	delete(c.claims, l)
}

func (c *DashboardFactsController) claimOf(l factLane) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n, ok := c.claims[l]; ok {
		return n
	}
	return c.claim
}

// forgetClaims drops the reduced claims of tenants whose queue is empty.
func (c *DashboardFactsController) forgetClaims(tenants []shared.ID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.claims) == 0 {
		return
	}
	keep := make(map[shared.ID]struct{}, len(tenants))
	for _, t := range tenants {
		keep[t] = struct{}{}
	}
	for l := range c.claims {
		if _, ok := keep[l.tenant]; !ok {
			delete(c.claims, l)
		}
	}
}

func (c *DashboardFactsController) publishQueueStats(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	st, err := c.store.QueueStatsForPlatform(ctx)
	if err != nil {
		c.logger.Warn("dashboard facts: queue stats failed", "error", err)
		return
	}
	metrics.DashboardFactQueueDepth.Set(float64(st.Depth))
	metrics.DashboardFactQueueOldestSeconds.Set(c.ageOf(st.Oldest))
	metrics.DashboardFactParkedAssets.Set(float64(st.Parked))
	metrics.DashboardFactParkedOldestSeconds.Set(c.ageOf(st.ParkedOldest))
}

func (c *DashboardFactsController) ageOf(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return max(c.now().Sub(t).Seconds(), 0)
}

// rotateAfter returns ids (sorted ascending) starting with the first id
// greater than last, wrapping around, so successive ticks serve tenants in
// round-robin.
func rotateAfter(ids []shared.ID, last shared.ID) []shared.ID {
	if last.IsZero() || len(ids) == 0 {
		return ids
	}
	ls := last.String()
	for i, id := range ids {
		if id.String() > ls {
			return append(append(make([]shared.ID, 0, len(ids)), ids[i:]...), ids[:i]...)
		}
	}
	return ids
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// DashboardFactRunStore is the storage of the reconcile controller
// (*postgres.DashboardFactsRepository).
type DashboardFactRunStore interface {
	PendingRunsForPlatform(ctx context.Context, nightlyEvery time.Duration, limit int) ([]dashboardfact.PendingRun, error)
	StartRun(ctx context.Context, tenantID shared.ID, kind dashboardfact.RunKind) (bool, error)
	RunStep(ctx context.Context, tenantID shared.ID, batchSize int) (dashboardfact.RunStep, error)
	AgedMarkingDueForPlatform(ctx context.Context, every time.Duration, limit int) ([]dashboardfact.AgedMarkingDue, error)
	MarkAgedAssets(ctx context.Context, tenantID shared.ID, since, until time.Time) (int, error)
	MaintainPartitionsForPlatform(ctx context.Context) (created, dropped, moved int, err error)
	ParkedDueForPlatform(ctx context.Context, limit int) ([]dashboardfact.ParkedAsset, error)
	ProcessParked(ctx context.Context, tenantID, assetID shared.ID, bound time.Duration) (int, error)
	ParkDirty(ctx context.Context, tenantID, assetID shared.ID, reason string) (dashboardfact.ParkedAsset, bool, error)
}

const (
	dashboardReconcileInterval = time.Minute
	dashboardReconcileTimeout  = 5 * time.Minute
	dashboardReconcileBudget   = 4 * time.Minute
	dashboardDaily             = 24 * time.Hour
	dashboardRunBatch          = 200
	dashboardPendingLimit      = 100
	// dashboardParkedBound bounds the retry of one parked asset; the retries
	// of a tick use at most half its budget.
	dashboardParkedBound = 2 * time.Minute
	dashboardParkedLimit = 20
)

// DashboardFactReconcileController runs full runs, age-band marking and F2
// partition upkeep.
type DashboardFactReconcileController struct {
	store        DashboardFactRunStore
	batch        int
	budget       time.Duration
	nightlyEvery time.Duration
	lastMaintain time.Time
	now          func() time.Time
	logger       *logger.Logger
}

// NewDashboardFactReconcileController creates the reconcile controller.
func NewDashboardFactReconcileController(store DashboardFactRunStore, log *logger.Logger) *DashboardFactReconcileController {
	if log == nil {
		log = logger.NewNop()
	}
	return &DashboardFactReconcileController{
		store: store, batch: dashboardRunBatch, budget: dashboardReconcileBudget, nightlyEvery: dashboardDaily,
		now: time.Now, logger: log,
	}
}

// Name returns the controller name.
func (c *DashboardFactReconcileController) Name() string { return "dashboard-facts-reconcile" }

// Interval returns the reconciliation interval.
func (c *DashboardFactReconcileController) Interval() time.Duration {
	return dashboardReconcileInterval
}

// ReconcileTimeout lets one tick run a few minutes of a long rebuild.
func (c *DashboardFactReconcileController) ReconcileTimeout() time.Duration {
	return dashboardReconcileTimeout
}

// Exclusive: one replica at a time.
func (c *DashboardFactReconcileController) Exclusive() bool { return true }

// Reconcile keeps the partitions, marks crossed age bands, and advances the
// pending full runs within the tick budget. Returns the assets-steps done.
func (c *DashboardFactReconcileController) Reconcile(ctx context.Context) (int, error) {
	deadline := c.now().Add(c.budget)
	c.maintainPartitions(ctx)
	c.markAged(ctx)
	c.retryParked(ctx, c.now().Add(c.budget/2))

	pending, err := c.store.PendingRunsForPlatform(ctx, c.nightlyEvery, dashboardPendingLimit)
	if err != nil {
		return 0, err
	}
	steps := 0
	var failed []error
	for _, p := range pending {
		if ctx.Err() != nil || !c.now().Before(deadline) {
			break
		}
		n, runErr := c.advance(ctx, p, deadline)
		steps += n
		if runErr != nil {
			// One tenant's failure must not stop the others; it is reported
			// as the tick's error (controller error metric) after the loop.
			c.logger.Error("dashboard facts: full run failed", "tenant_id", p.TenantID.String(),
				"kind", string(p.Kind), "error", runErr)
			failed = append(failed, runErr)
		}
	}
	return steps, errors.Join(failed...)
}

// advance starts (when needed) and steps one tenant's run until it is done
// or the deadline passes; an unfinished run resumes on the next tick.
func (c *DashboardFactReconcileController) advance(ctx context.Context, p dashboardfact.PendingRun, deadline time.Time) (int, error) {
	if !p.InProgress {
		if _, err := c.store.StartRun(ctx, p.TenantID, p.Kind); err != nil {
			return 0, err
		}
	}
	steps := 0
	for ctx.Err() == nil && c.now().Before(deadline) {
		s, err := c.store.RunStep(ctx, p.TenantID, c.batch)
		if errors.Is(err, dashboardfact.ErrOrganizationDeleting) {
			return steps, nil // gone soon; if the deletion fails the run resumes
		}
		if err != nil {
			return steps, err
		}
		steps++
		// A first build finds every fact missing: that is not drift.
		if s.Drift > 0 && s.Kind != dashboardfact.RunInitial {
			metrics.DashboardFactDriftRowsTotal.WithLabelValues(string(s.Kind)).Add(float64(s.Drift))
			c.logger.Warn("dashboard facts: drift corrected", "tenant_id", p.TenantID.String(),
				"kind", string(s.Kind), "rows", s.Drift)
		}
		if s.Done {
			metrics.DashboardFactRunsTotal.WithLabelValues(string(s.Kind)).Inc()
			return steps, nil
		}
	}
	return steps, ctx.Err()
}

func (c *DashboardFactReconcileController) maintainPartitions(ctx context.Context) {
	if !c.lastMaintain.IsZero() && c.now().Sub(c.lastMaintain) < dashboardDaily {
		return
	}
	created, dropped, moved, err := c.store.MaintainPartitionsForPlatform(ctx)
	if err != nil {
		c.logger.Error("dashboard facts: partition upkeep failed", "error", err)
		return
	}
	c.lastMaintain = c.now()
	if created+dropped+moved > 0 {
		c.logger.Info("dashboard facts: partitions", "created", created, "dropped", dropped, "rows_moved", moved)
	}
}

// retryParked processes the parked assets whose retry time has come, each on
// its own with a longer bound than the queue's. One that stops again is
// parked again with a longer delay; the parked gauge and alert show it.
func (c *DashboardFactReconcileController) retryParked(ctx context.Context, until time.Time) {
	due, err := c.store.ParkedDueForPlatform(ctx, dashboardParkedLimit)
	if err != nil {
		c.logger.Error("dashboard facts: listing parked assets failed", "error", err)
		return
	}
	for _, p := range due {
		bound := min(dashboardParkedBound, until.Sub(c.now()))
		if ctx.Err() != nil || bound < dashboardFactsMinBound {
			return
		}
		n, err := c.store.ProcessParked(ctx, p.TenantID, p.AssetID, bound)
		if be, ok := dashboardfact.AsBound(err); ok {
			metrics.DashboardFactBatchStopsTotal.WithLabelValues(be.Reason).Inc()
			again, parked, perr := c.store.ParkDirty(ctx, p.TenantID, p.AssetID, be.Reason)
			if perr != nil {
				c.logger.Error("dashboard facts: parking asset again failed", "tenant_id", p.TenantID.String(),
					"asset_id", p.AssetID.String(), "error", perr)
				continue
			}
			if parked {
				metrics.DashboardFactParksTotal.WithLabelValues(be.Reason).Inc()
				c.logger.Warn("dashboard facts: parked asset still exceeds its bound", "tenant_id", p.TenantID.String(),
					"asset_id", p.AssetID.String(), "attempts", again.Attempts, "retry_after", again.RetryAfter,
					"reason", be.Reason)
			}
			continue
		}
		if err != nil {
			c.logger.Error("dashboard facts: parked asset retry failed", "tenant_id", p.TenantID.String(),
				"asset_id", p.AssetID.String(), "error", err)
			continue
		}
		c.logger.Info("dashboard facts: parked asset processed", "tenant_id", p.TenantID.String(),
			"asset_id", p.AssetID.String(), "marks", n, "attempts", p.Attempts)
	}
}

func (c *DashboardFactReconcileController) markAged(ctx context.Context) {
	due, err := c.store.AgedMarkingDueForPlatform(ctx, dashboardDaily, 1000)
	if err != nil {
		c.logger.Error("dashboard facts: age-band marking failed", "error", err)
		return
	}
	now := c.now()
	for _, d := range due {
		if ctx.Err() != nil {
			return
		}
		if _, err := c.store.MarkAgedAssets(ctx, d.TenantID, d.Since, now); err != nil {
			c.logger.Error("dashboard facts: age-band marking failed", "tenant_id", d.TenantID.String(), "error", err)
		}
	}
}
