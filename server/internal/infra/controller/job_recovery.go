package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"

	"github.com/openctemio/openctem/server/internal/metrics"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// JobRecoveryControllerConfig configures the JobRecoveryController.
type JobRecoveryControllerConfig struct {
	// Interval is how often to run the job recovery check.
	// Default: 60 seconds.
	Interval time.Duration

	// LeaseDuration is the command lease length (the repository's). A
	// recovery pass more than half of it after the previous successful one
	// means the platform was away: see platformGap. Default:
	// command.DefaultLeaseDuration.
	LeaseDuration time.Duration

	// MaxRetries is the maximum number of retry attempts for a job.
	// After this many retries, the job will be marked as failed.
	// Default: 3.
	MaxRetries int

	// Logger for logging.
	Logger *logger.Logger
}

// JobRecoveryController recovers stuck jobs and re-queues them.
// This is a reconciliation controller that ensures jobs don't get lost if a sensor
// goes offline or fails to complete them.
//
// The controller performs two main tasks:
//  1. Recover held jobs: a command whose lease ran out (its sensor died or
//     lost it) or that stalled goes back to the queue. The lease is the only
//     mechanism; after a platform gap the expired leases get one more lease
//     instead (platformGap), since no sensor could renew while the platform
//     was away.
//  2. Clean up: Mark orphaned jobs as failed if they exceed retry limit
//
// Expiry is NOT this controller's job — see the note in Reconcile;
// app/command.ExpirationChecker owns it, because expiry has to notify the
// owning scan run and a raw UPDATE here cannot.
type JobRecoveryController struct {
	commandRepo command.Repository
	config      *JobRecoveryControllerConfig
	logger      *logger.Logger
	steps       StepFailureNotifier

	now func() time.Time
	// lastPass is when the lease step last ran without an error; zero
	// until the first one in this process.
	lastPass time.Time
}

// StepFailureNotifier is told when a workflow step's command died here.
// Satisfied by the scan run service.
type StepFailureNotifier interface {
	OnStepFailed(ctx context.Context, tenantID shared.ID, runID, stepKey, errorMessage, errorCode string) error
}

// SetStepFailureNotifier wires the scan workflow: a command failed for exhausting
// its dispatch attempts then fails its step (and settles the run) right away,
// instead of the run hanging until the run timeout reports a generic
// "no result reported before timeout".
func (c *JobRecoveryController) SetStepFailureNotifier(n StepFailureNotifier) { c.steps = n }

// NewJobRecoveryController creates a new JobRecoveryController.
func NewJobRecoveryController(
	commandRepo command.Repository,
	config *JobRecoveryControllerConfig,
) *JobRecoveryController {
	if config == nil {
		config = &JobRecoveryControllerConfig{}
	}
	if config.Interval == 0 {
		config.Interval = 60 * time.Second
	}
	if config.LeaseDuration <= 0 {
		config.LeaseDuration = command.DefaultLeaseDuration
	}
	if config.MaxRetries == 0 {
		config.MaxRetries = 3
	}
	if config.Logger == nil {
		config.Logger = logger.NewNop()
	}

	return &JobRecoveryController{
		commandRepo: commandRepo,
		config:      config,
		logger:      config.Logger,
		now:         time.Now,
	}
}

// platformGap reports whether this pass follows a platform gap, and why: it
// is the first pass since this process started (how long the platform was
// down before is unknown), or the previous successful pass ran more than
// half a lease ago (the process stalled, or the database was unreachable).
// In both cases sensors could not renew their leases, so an expired lease
// says nothing about its holder yet.
func (c *JobRecoveryController) platformGap(now time.Time) (bool, string) {
	if c.lastPass.IsZero() {
		return true, "first recovery pass since the API started"
	}
	limit := max(c.config.LeaseDuration/2, c.config.Interval+c.config.Interval/2)
	if gap := now.Sub(c.lastPass); gap > limit {
		return true, fmt.Sprintf("the previous recovery pass ran %s ago (expected every %s)",
			gap.Round(time.Second), c.config.Interval)
	}
	return false, ""
}

// Name returns the controller name.
func (c *JobRecoveryController) Name() string {
	return "job-recovery"
}

// Interval returns the reconciliation interval.
func (c *JobRecoveryController) Interval() time.Duration {
	return c.config.Interval
}

// Reconcile recovers stuck jobs and expires old ones.
func (c *JobRecoveryController) Reconcile(ctx context.Context) (int, error) {
	totalProcessed := 0

	// Step 2b: Release pending work pinned to a sensor that went offline or
	// was disabled. Without it a zone batch pinned at trigger time to a sensor
	// that then died waited for the run timeout (RFC-030 B7).
	released, err := c.commandRepo.ReleasePendingFromUnavailableSensors(ctx)
	if err != nil {
		c.logger.Error("failed to release pending commands of unavailable sensors",
			"error", err,
		)
	} else if released > 0 {
		c.logger.Info("released pending commands pinned to unavailable sensors",
			"count", released,
		)
		totalProcessed += int(released)
	}

	// NOTE: expiry is deliberately NOT done here — neither for regular
	// (non-platform) commands nor for queued platform jobs.
	// app/command.ExpirationChecker owns both: it calls
	// scanrun.OnStepFailed(..., "COMMAND_EXPIRED" / "PLATFORM_JOB_EXPIRED_IN_QUEUE")
	// so the owning scan run learns its step died.
	//
	// This controller used to run commandRepo.ExpireOldCommands() on the same
	// 60s tick — a raw UPDATE over a strict subset of the same rows. Whenever it
	// won that race the row flipped to 'expired' before FindExpired() saw it,
	// and the run was never notified, so a scan hung until some other timeout
	// caught it. ExpireOldPlatformJobs was the identical mistake one step over,
	// and worse: platform jobs are created with expires_at NULL, so FindExpired
	// never covered them at all and the raw UPDATE was the *only* thing that
	// ever reaped them. Every platform job that timed out in the queue took its
	// scan run down silently, and the run hung until ScanTimeoutController
	// reported a generic timeout instead of "expired in queue".
	//
	// Both raw-UPDATE reapers have since been deleted from the repository
	// entirely, so this cannot be reintroduced by accident: expiry has exactly
	// one implementation and it notifies the run.

	// Step 2c: Take back commands whose lease ran out (RFC-035 D6): the
	// sensor holding them stopped renewing (it died, or lost them), so they
	// go back to the queue now instead of at the run timeout. The holder can
	// no longer complete them (fenced by sensor, state and lease epoch).
	// After a platform gap the leases that ran out get one more lease
	// instead, and stalls are not judged: the sensors could not renew or
	// report while the platform was away.
	now := c.now()
	if gap, why := c.platformGap(now); gap {
		if c.extendAfterGap(ctx, why) {
			c.lastPass = now
		}
		return totalProcessed + c.failExhausted(ctx), nil
	}
	requeued, ok := c.requeueExpired(ctx)
	if ok {
		c.lastPass = now
	}
	totalProcessed += requeued
	totalProcessed += c.reapStalled(ctx)

	return totalProcessed + c.failExhausted(ctx), nil
}

// extendAfterGap gives the leases that ran out during a platform gap one
// more lease (command.LeaseExtender). Returns false when it could not run, so
// the next pass is still treated as following the gap.
func (c *JobRecoveryController) extendAfterGap(ctx context.Context, why string) bool {
	ext, ok := c.commandRepo.(command.LeaseExtender)
	if !ok {
		return true
	}
	n, err := ext.ExtendExpiredLeases(ctx, command.MaxPlatformGapExtension)
	if err != nil {
		c.logger.Error("failed to extend command leases after a platform gap", "error", err)
		return false
	}
	if n > 0 {
		metrics.CommandLeasesExtendedAfterGapTotal.Add(float64(n))
	}
	c.logger.Info("platform gap: expired command leases extended by one lease instead of re-queued",
		"reason", why, "extended", n)
	return true
}

// requeueExpired re-queues the commands whose lease ran out. ok is false
// when the step failed.
func (c *JobRecoveryController) requeueExpired(ctx context.Context) (int, bool) {
	reaper, ok := c.commandRepo.(command.LeaseReaper)
	if !ok {
		return 0, true
	}
	requeued, err := reaper.RequeueExpiredLeases(ctx)
	if err != nil {
		c.logger.Error("failed to re-queue commands with an expired lease", "error", err)
		return 0, false
	}
	if len(requeued) > 0 {
		metrics.CommandLeasesExpiredTotal.Add(float64(len(requeued)))
		for _, rq := range requeued {
			holder := ""
			if rq.SensorID != nil {
				holder = rq.SensorID.String()
			}
			c.logger.Info("re-queued command: its lease ran out",
				"command_id", rq.ID.String(), "tenant_id", rq.TenantID.String(),
				"sensor_id", holder, "lease_epoch", rq.Epoch)
		}
	}
	return len(requeued), true
}

// reapStalled takes back running commands that stalled (no target finished
// within their stall window, while their sensor reports progress) or ran far
// past their task budget (research/122). A slow but progressing task is left
// alone; a dead sensor is the lease step. A stalled task's holder is first
// asked to stop it and hand back what it finished (its heartbeat answer lists
// it as stop_command_ids); the re-queue takes it back only if no answer comes
// in time.
func (c *JobRecoveryController) reapStalled(ctx context.Context) int {
	total := 0
	if stopper, ok := c.commandRepo.(command.StallStopper); ok {
		stopped, err := stopper.RequestStopForStalled(ctx)
		if err != nil {
			c.logger.Error("failed to request stops of stalled commands", "error", err)
		}
		for _, rq := range stopped {
			holder := ""
			if rq.SensorID != nil {
				holder = rq.SensorID.String()
			}
			c.logger.Info("stalled command: asked its sensor to stop it and hand back what it finished",
				"command_id", rq.ID.String(), "tenant_id", rq.TenantID.String(), "sensor_id", holder)
		}
		total += len(stopped)
	}
	if reaper, ok := c.commandRepo.(command.StallReaper); ok {
		requeued, err := reaper.RequeueStalledCommands(ctx)
		if err != nil {
			c.logger.Error("failed to re-queue stalled commands", "error", err)
		} else if len(requeued) > 0 {
			metrics.CommandsStalledTotal.Add(float64(len(requeued)))
			for _, rq := range requeued {
				holder := ""
				if rq.SensorID != nil {
					holder = rq.SensorID.String()
				}
				c.logger.Info("re-queued command: stalled or past its budget",
					"command_id", rq.ID.String(), "tenant_id", rq.TenantID.String(),
					"sensor_id", holder, "lease_epoch", rq.Epoch)
			}
			total += len(requeued)
		}
	}
	return total
}

// failExhausted fails the commands that exceeded the dispatch attempts or
// re-queues, and tells their scan runs (poison commands). Platform-side
// failures do not move these counters, so it also runs after a gap.
func (c *JobRecoveryController) failExhausted(ctx context.Context) int {
	if failer, ok := c.commandRepo.(command.ExhaustedFailer); ok && c.steps != nil {
		failed, err := failer.FailExhaustedCommandsReturning(ctx, c.config.MaxRetries)
		if err != nil {
			c.logger.Error("failed to mark exhausted commands as failed", "error", err)
			return 0
		}
		if len(failed) > 0 {
			c.logger.Info("marked exhausted commands as failed",
				"count", len(failed), "max_retries", c.config.MaxRetries)
			c.notifyExhausted(ctx, failed)
		}
		return len(failed)
	}
	failedExhausted, err := c.commandRepo.FailExhaustedCommands(ctx, c.config.MaxRetries)
	if err != nil {
		c.logger.Error("failed to mark exhausted commands as failed", "error", err)
		return 0
	}
	if failedExhausted > 0 {
		c.logger.Info("marked exhausted commands as failed",
			"count", failedExhausted, "max_retries", c.config.MaxRetries)
	}
	return int(failedExhausted)
}

// notifyExhausted fails the workflow step of each exhausted command.
func (c *JobRecoveryController) notifyExhausted(ctx context.Context, failed []*command.Command) {
	for _, cmd := range failed {
		var p scanrun.StepCommandPayload
		if err := json.Unmarshal(cmd.Payload, &p); err != nil || !p.IsRoutable() {
			continue // not a scan workflow command
		}
		msg := fmt.Sprintf("the command was handed to a sensor %d times and never finished (max dispatch attempts exceeded)", cmd.DispatchAttempts)
		code := scanrun.FailureCommandExhausted
		if cmd.FailureCode != "" {
			// Failed on sensors for infrastructure reasons: say which.
			msg, code = cmd.ErrorMessage, cmd.FailureCode
		}
		if err := c.steps.OnStepFailed(ctx, cmd.TenantID, p.ScanRunID, p.StepKey, msg, code); err != nil {
			c.logger.Error("failed to fail the scan workflow step of an exhausted command",
				"command_id", cmd.ID.String(), "scan_run_id", p.ScanRunID, "step_key", p.StepKey, "error", err)
		}
	}
}
