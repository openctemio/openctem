// Package controller implements reconciliation loop controllers
// for self-healing background operations.
//
// Controllers periodically reconcile the desired state of the system with its actual state.
// Each controller runs in its own goroutine and handles a specific aspect of the system:
// - SensorHealthController: Marks stale sensors as offline, cleans up expired leases
// - JobRecoveryController: Recovers stuck jobs and re-queues them
// - QueuePriorityController: Recalculates queue priorities for fair scheduling
// - TokenCleanupController: Cleans up expired bootstrap tokens
// - AuditRetentionController: Manages audit log retention
//
// Design principles:
// - Each controller is independent and can fail without affecting others
// - Controllers are idempotent - running multiple times has the same effect
// - Controllers use optimistic locking to handle concurrent modifications
// - All state changes are logged for debugging and monitoring
package controller

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/dbtrace"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/domain/controllerlease"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Controller defines the interface for a reconciliation loop controller.
// Controllers are responsible for maintaining a specific aspect of system state.
type Controller interface {
	// Name returns the unique name of this controller.
	Name() string

	// Interval returns how often this controller should run.
	Interval() time.Duration

	// Reconcile performs the reconciliation logic.
	// It should be idempotent - running multiple times should have the same effect.
	// Returns the number of items processed and any error encountered.
	Reconcile(ctx context.Context) (int, error)
}

// ReconcileTimeouter is an optional Controller extension. By default a
// reconcile is bounded by the controller's tick Interval, which suits pollers
// whose per-run work is trivial. A controller whose single run can legitimately
// take much longer than the interval — e.g. the ingest worker polls every few
// seconds but must run a claimed batch through the full ingest pipeline —
// implements this to request a larger per-run timeout. A non-positive value
// falls back to the interval. Controllers that don't implement it are unaffected.
type ReconcileTimeouter interface {
	ReconcileTimeout() time.Duration
}

// Metrics defines the interface for controller metrics collection.
type Metrics interface {
	// RecordReconcile records a reconciliation run.
	RecordReconcile(controller string, itemsProcessed int, duration time.Duration, err error)

	// SetControllerRunning sets whether a controller is running.
	SetControllerRunning(controller string, running bool)

	// IncrementReconcileErrors increments the error counter.
	IncrementReconcileErrors(controller string)

	// SetLastReconcileTime sets the last reconcile timestamp.
	SetLastReconcileTime(controller string, t time.Time)
}

// Exclusive is an optional Controller extension for work that is not
// idempotent (retention sweeps, refreshes that call external services): with
// a lease store set on the manager, each reconcile first takes the controller
// lease "controller:<name>" (RFC-046 §11, P1.8), so with several API
// replicas exactly one runs it at a time. A replica that does not get the
// lease skips the tick; only the run at its start tries again (firstRun).
//
// A run can be cut off at any point (the server is killed or cannot renew
// the lease) and starts again within minutes: Reconcile must follow its
// ctx and must be safe to start over.
type Exclusive interface {
	Exclusive() bool
}

// startRetry and startWait are how often and for how long the run at the start
// of the server tries again to get a lease another server holds. The lease of a
// killed server ends within ControllerTTL. One left by v0.37.0 or earlier can
// end up to shared.ClockTolerance later than that without being taken over at
// once, so the wait covers both.
const (
	startRetry = time.Minute
	startWait  = controllerlease.ControllerTTL + shared.ClockTolerance + startRetry
)

// Manager manages multiple controllers, running them in parallel goroutines.
type Manager struct {
	controllers []Controller
	metrics     Metrics
	leases      controllerlease.Store
	holder      string
	// leaseRenew overrides the renewal period (a third of the lease TTL);
	// tests only.
	leaseRenew time.Duration
	logger     *logger.Logger
	running    bool
	stopCh     chan struct{}
	wg         sync.WaitGroup
	mu         sync.Mutex
}

// ManagerConfig configures the controller manager.
type ManagerConfig struct {
	// Metrics collector (optional)
	Metrics Metrics

	// Leases and LeaseHolder run Exclusive controllers on one replica at a
	// time (optional; without them they run on every replica, as before).
	Leases      controllerlease.Store
	LeaseHolder string

	// Logger (required)
	Logger *logger.Logger
}

// NewManager creates a new controller manager.
func NewManager(cfg *ManagerConfig) *Manager {
	return &Manager{
		controllers: make([]Controller, 0),
		metrics:     cfg.Metrics,
		leases:      cfg.Leases,
		holder:      cfg.LeaseHolder,
		logger:      cfg.Logger,
		stopCh:      make(chan struct{}),
	}
}

// Register adds a controller to the manager.
func (m *Manager) Register(c Controller) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.running {
		panic("cannot register controllers while manager is running")
	}

	m.controllers = append(m.controllers, c)

	// Publish the running gauge at 0 on registration so the series exists
	// before Start. Prometheus cannot alert on `controller_running == 0` for a
	// series that was never emitted, so without this a controller that is
	// registered but never started is indistinguishable from one that does not
	// exist. runController flips it to 1.
	if m.metrics != nil {
		m.metrics.SetControllerRunning(c.Name(), false)
	}

	m.logger.Info("controller registered",
		"name", c.Name(),
		"interval", c.Interval().String(),
	)
}

// Start starts all registered controllers.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return fmt.Errorf("controller manager already running")
	}
	m.running = true
	m.stopCh = make(chan struct{})
	m.mu.Unlock()

	m.logger.Info("starting controller manager",
		"controller_count", len(m.controllers),
	)

	// Start each controller in its own goroutine
	for _, c := range m.controllers {
		m.wg.Add(1)
		go m.runController(ctx, c)
	}

	return nil
}

// Stop stops all controllers gracefully: it ends the waits for a lease at once
// and lets a run in progress end. It does not cancel a run, because some jobs
// store a canceled run as done; a run that outlasts the grace period of the
// process is cut off, and the next server starts it again within minutes.
func (m *Manager) Stop() error {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return nil
	}
	m.running = false
	close(m.stopCh)
	m.mu.Unlock()

	m.logger.Info("stopping controller manager")

	// Wait for all controllers to stop
	m.wg.Wait()

	m.logger.Info("controller manager stopped")
	return nil
}

// runController runs a single controller's reconciliation loop.
func (m *Manager) runController(ctx context.Context, c Controller) {
	defer m.wg.Done()

	name := c.Name()
	interval := c.Interval()

	m.logger.Info("starting controller", "name", name, "interval", interval)

	if m.metrics != nil {
		m.metrics.SetControllerRunning(name, true)
	}

	// The ticks count from the start of the server, not from the end of the
	// first run: servers started together tick together, and the lease lets
	// one of them run, also after some had to wait for their first run.
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Run immediately on start
	m.firstRun(ctx, c)
	select {
	case <-ticker.C: // passed during the first run
	default:
	}

	for {
		select {
		case <-ctx.Done():
			m.logger.Info("controller stopping (context canceled)", "name", name)
			if m.metrics != nil {
				m.metrics.SetControllerRunning(name, false)
			}
			return

		case <-m.stopCh:
			m.logger.Info("controller stopping (manager stopped)", "name", name)
			if m.metrics != nil {
				m.metrics.SetControllerRunning(name, false)
			}
			return

		case <-ticker.C:
			m.reconcileOnce(ctx, c)
		}
	}
}

// firstRun runs c at the start of the server. When another server holds c's
// lease, that server may have been killed: firstRun tries again every
// startRetry until it gets the lease, for a little longer than such a lease can
// last (startWait),
// instead of leaving the job to the next tick, up to a day later. Later ticks
// do not wait, so servers do not repeat a job one after another.
func (m *Manager) firstRun(ctx context.Context, c Controller) {
	if m.reconcileOnce(ctx, c) || c.Interval() <= startRetry || ctx.Err() != nil {
		return
	}
	name := c.Name()
	holder, err := m.leases.Holder(ctx, controllerlease.ControllerPrefix+name)
	if err != nil {
		holder = "unknown"
	}
	m.logger.Info("controller waits for its lease, held by another server",
		"name", name, "holder", holder, "retry_every", startRetry, "wait_at_most", startWait)

	giveUp := time.NewTimer(startWait)
	defer giveUp.Stop()
	retry := time.NewTicker(startRetry)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-giveUp.C:
			m.logger.Info("controller did not get its lease; it runs at its normal interval", "name", name)
			return
		case <-retry.C:
			if m.reconcileOnce(ctx, c) {
				return
			}
		}
	}
}

// reconcileOnce runs a single reconciliation for a controller. It returns
// false when the controller did not run because it did not get its lease.
func (m *Manager) reconcileOnce(ctx context.Context, c Controller) bool {
	name := c.Name()
	start := time.Now()

	// Create a timeout context for this reconciliation. Default is the tick
	// interval; a controller may opt into a longer per-run budget (e.g. a queue
	// drainer that processes a batch inline) via ReconcileTimeouter.
	timeout := c.Interval()
	if t, ok := c.(ReconcileTimeouter); ok {
		if d := t.ReconcileTimeout(); d > 0 {
			timeout = d
		}
	}
	reconcileCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// An exclusive controller runs only while it holds its lease.
	if release, ok := m.holdLease(reconcileCtx, cancel, c, timeout); !ok {
		return false
	} else if release != nil {
		defer release()
	}

	count, err := m.reconcileRecovered(reconcileCtx, c)
	duration := time.Since(start)

	if err != nil {
		m.logger.Error("controller reconcile failed",
			"name", name,
			"duration", duration,
			"error", err,
		)
		if m.metrics != nil {
			m.metrics.IncrementReconcileErrors(name)
			m.metrics.RecordReconcile(name, count, duration, err)
		}
	} else {
		if count > 0 {
			m.logger.Info("controller reconcile completed",
				"name", name,
				"items_processed", count,
				"duration", duration,
			)
		}
		// No log when zero items — reduces noise in dev/prod logs
		if m.metrics != nil {
			m.metrics.RecordReconcile(name, count, duration, nil)
		}
	}

	if m.metrics != nil {
		m.metrics.SetLastReconcileTime(name, time.Now())
	}
	return true
}

// reconcileRecovered runs c.Reconcile and turns a panic in it into a
// failed run: logged with the controller's name and the stack, counted in
// openctem_panics_recovered_total and in the controller's reconcile errors.
// Without it one panicking controller killed the whole API process, and a
// deterministic panic crash-looped every replica; now the controller runs
// again on its next tick.
func (m *Manager) reconcileRecovered(ctx context.Context, c Controller) (count int, err error) {
	// Names the controller on the line of a slow database call.
	ctx = dbtrace.WithJob(ctx, c.Name())
	var rerr error
	if perr := safego.Run(m.logger, "controller:"+c.Name(), func() { count, rerr = c.Reconcile(ctx) }); perr != nil {
		return 0, perr
	}
	return count, rerr
}

// leased reports whether c runs under a lease: it is Exclusive and the manager
// has a lease store.
func (m *Manager) leased(c Controller) bool {
	ex, ok := c.(Exclusive)
	return ok && ex.Exclusive() && m.leases != nil && m.holder != ""
}

// holdLease takes c's lease and renews it while c reconciles. The run is
// canceled when the lease is lost, and shortly before it ends when no renewal
// succeeded: another server may take it then. ok is false when the lease was
// not taken (the run is skipped). release is nil when no lease is involved.
func (m *Manager) holdLease(ctx context.Context, cancel context.CancelFunc, c Controller, timeout time.Duration) (release func(), ok bool) {
	if !m.leased(c) {
		return nil, true
	}
	ttl := controllerlease.ClampTTL(min(timeout+30*time.Second, controllerlease.ControllerTTL))
	asked := time.Now()
	lease, got, err := m.leases.TryAcquire(ctx, controllerlease.ControllerPrefix+c.Name(), m.holder, ttl)
	if err != nil {
		m.logger.Warn("controller lease unavailable; skipping this run", "name", c.Name(), "error", err)
		return nil, false
	}
	if !got {
		m.logger.Debug("controller lease held by another replica; skipping this run", "name", c.Name())
		return nil, false
	}
	// On a timer of its own, so that a renewal that hangs cannot delay it.
	ended := time.AfterFunc(runFor(asked, ttl), func() {
		m.logger.Warn("controller lease ends without a renewal; stopping this run", "name", c.Name(), "epoch", lease.Epoch)
		cancel()
	})
	stop := make(chan struct{})
	done := make(chan struct{})
	safego.Go(m.logger, "controller-lease-renewal", func() {
		defer close(done)
		m.renewLease(stop, lease, ttl, ended, func() {
			m.logger.Warn("controller lease lost; stopping this run", "name", c.Name(), "epoch", lease.Epoch)
			cancel()
		})
	})
	return func() {
		close(stop)
		<-done
		ended.Stop()
		rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer rcancel()
		if err := m.leases.Release(rctx, lease); err != nil {
			m.logger.Warn("failed to release controller lease", "name", c.Name(), "error", err)
		}
	}, true
}

// runFor is how long from now a run may go on under a lease asked for at asked.
// It ends a little before the lease does (10 seconds for one of 5 minutes), so
// that the run has stopped when another server can take the lease.
func runFor(asked time.Time, ttl time.Duration) time.Duration {
	return time.Until(asked.Add(ttl - ttl/30))
}

// renewLease renews lease every third of its TTL until stop is closed, and
// moves the ended timer with each renewal. After an error it tries again
// sooner. It calls lost and returns when the lease is gone.
func (m *Manager) renewLease(stop <-chan struct{}, lease controllerlease.Lease, ttl time.Duration, ended *time.Timer, lost func()) {
	every := ttl / 3
	if m.leaseRenew > 0 {
		every = m.leaseRenew
	}
	next := time.NewTimer(every)
	defer next.Stop()
	for {
		select {
		case <-stop:
			return
		case <-next.C:
		}
		asked := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		held, err := m.leases.Renew(ctx, lease, ttl)
		cancel()
		switch {
		case err != nil:
			m.logger.Debug("controller lease not renewed; trying again", "lease", lease.Name, "error", err)
			next.Reset(every / 10)
		case !held:
			lost()
			return
		default:
			ended.Reset(runFor(asked, ttl))
			next.Reset(every)
		}
	}
}

// IsRunning checks if the manager is running.
func (m *Manager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

// ControllerCount returns the number of registered controllers.
func (m *Manager) ControllerCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.controllers)
}

// ControllerNames returns the names of all registered controllers.
func (m *Manager) ControllerNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	names := make([]string, len(m.controllers))
	for i, c := range m.controllers {
		names[i] = c.Name()
	}
	return names
}
