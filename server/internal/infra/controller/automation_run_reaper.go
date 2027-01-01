package controller

import (
	"context"
	"time"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AutomationRunReaper takes care of the automation runs a stopped server
// left. Runs execute in memory, so after a restart (or a crash) they stay
// pending or running. A run goes on from its last finished step when that
// repeats nothing outside; otherwise it fails with the reason, and a person
// starts the automation again. It runs on start and every minute.
type AutomationRunReaper struct {
	repo   automationdom.RunRecovery
	runner RunContinuer
	logger *logger.Logger
	now    func() time.Time
}

// RunContinuer executes a waiting run (the automation executor).
type RunContinuer interface {
	ContinueIfIdle(tenantID, runID shared.ID)
}

const (
	// automationRunLost is how long after its start a run still running has
	// no server left: twice a run's time limit.
	automationRunLost = 10 * time.Minute
	// automationRunPickup is how old a waiting run is before recovery starts
	// it: its own server has taken it by then, when it is alive and free.
	automationRunPickup = 2 * time.Minute
	// automationRunExpiry is how old a run that never started may be and
	// still start.
	automationRunExpiry = 24 * time.Hour
	// automationRunBatch bounds the waiting runs taken in one pass.
	automationRunBatch = 1000
)

// NewAutomationRunReaper builds the controller; a nil runner only ends runs.
func NewAutomationRunReaper(repo automationdom.RunRecovery, runner RunContinuer, log *logger.Logger) *AutomationRunReaper {
	if log == nil {
		log = logger.NewNop()
	}
	return &AutomationRunReaper{repo: repo, runner: runner, logger: log, now: time.Now}
}

// Name returns the controller name.
func (c *AutomationRunReaper) Name() string { return "automation-run-reaper" }

// Interval returns the reconciliation interval.
func (c *AutomationRunReaper) Interval() time.Duration { return time.Minute }

// Reconcile settles the interrupted runs and starts the waiting ones.
func (c *AutomationRunReaper) Reconcile(ctx context.Context) (int, error) {
	now := c.now()
	n, err := c.repo.RecoverRuns(ctx, automationdom.RecoverRunsInput{
		StartedBefore: now.Add(-automationRunLost),
		PendingBefore: now.Add(-automationRunExpiry),
		UnsafeReason: "interrupted: the server stopped while a step that changes things was under way. " +
			"The step may or may not have taken effect and was not run again. Check it, then start the automation again.",
		RepeatReason:  "interrupted again after it was continued once. Start the automation again.",
		ExpiredReason: "not started: the run waited more than 24 hours. Start the automation again if it is still needed.",
	})
	if err != nil {
		c.logger.Error("failed to recover automation runs", "error", err)
		return 0, err
	}
	if n.Failed > 0 || n.Continued > 0 {
		c.logger.Warn("recovered interrupted automation runs", "failed", n.Failed, "continued", n.Continued)
	}
	if c.runner != nil {
		waiting, err := c.repo.WaitingRuns(ctx, now.Add(-automationRunPickup), automationRunBatch)
		if err != nil {
			c.logger.Error("failed to list waiting automation runs", "error", err)
			return 0, err
		}
		for _, run := range waiting {
			c.runner.ContinueIfIdle(run.TenantID, run.ID)
		}
	}
	return int(n.Failed + n.Continued), nil
}

// Exclusive: one API replica at a time (controller lease).
func (c *AutomationRunReaper) Exclusive() bool { return true }
