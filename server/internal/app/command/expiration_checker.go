package command

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/scanrun"
	"github.com/openctemio/openctem/server/internal/safego"

	"github.com/openctemio/openctem/server/internal/metrics"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// stepFailer is the slice of scanrun.Service this checker needs: a way to tell
// the owning run that the step it is waiting on is dead. Narrowed to an
// interface so the notification can be asserted in a test — silently skipping
// it is the failure mode this file exists to prevent.
type stepFailer interface {
	OnStepFailed(ctx context.Context, tenantID shared.ID, runID, stepKey, errorMessage, errorCode string) error
}

// ExpirationChecker periodically checks for expired commands and handles them.
type ExpirationChecker struct {
	commandRepo    commanddom.Repository
	scanRunService stepFailer
	logger         *logger.Logger

	interval        time.Duration
	maxQueueMinutes int
	stopCh          chan struct{}
	wg              sync.WaitGroup
}

// ExpirationCheckerConfig holds configuration for the command expiration checker.
type ExpirationCheckerConfig struct {
	// CheckInterval is how often to check for expired commands (default: 1 minute)
	CheckInterval time.Duration

	// MaxQueueMinutes is how long a platform job may sit in the dispatch queue
	// before it is expired (default: 60 minutes).
	MaxQueueMinutes int
}

// NewExpirationChecker creates a new ExpirationChecker.
func NewExpirationChecker(
	commandRepo commanddom.Repository,
	scanRunService *scanrun.Service,
	cfg ExpirationCheckerConfig,
	log *logger.Logger,
) *ExpirationChecker {
	interval := cfg.CheckInterval
	if interval == 0 {
		interval = time.Minute
	}

	maxQueueMinutes := cfg.MaxQueueMinutes
	if maxQueueMinutes == 0 {
		maxQueueMinutes = 60
	}

	// A nil *scanrun.Service wrapped in an interface is non-nil, which would
	// turn "no scan run service configured" into a nil-pointer panic on the
	// first expired command. Keep the nil.
	var failer stepFailer
	if scanRunService != nil {
		failer = scanRunService
	}

	return &ExpirationChecker{
		commandRepo:     commandRepo,
		scanRunService:  failer,
		logger:          log.With("component", "command_expiration_checker"),
		interval:        interval,
		maxQueueMinutes: maxQueueMinutes,
		stopCh:          make(chan struct{}),
	}
}

// Start starts the command expiration checker.
func (c *ExpirationChecker) Start() {
	c.wg.Add(1)
	safego.Go(c.logger, "command-expiry:loop", c.run)
	c.logger.Info("command expiration checker started", "interval", c.interval)
}

// Stop stops the command expiration checker gracefully.
func (c *ExpirationChecker) Stop() {
	close(c.stopCh)
	c.wg.Wait()
	c.logger.Info("command expiration checker stopped")
}

func (c *ExpirationChecker) run() {
	defer c.wg.Done()

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			_ = safego.Run(c.logger, "command-expiry:tick", c.checkAndExpire)
			_ = safego.Run(c.logger, "command-expiry:platform-tick", c.checkAndExpireQueuedPlatformJobs)
		case <-c.stopCh:
			return
		}
	}
}

func (c *ExpirationChecker) checkAndExpire() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Find expired pending commands
	expiredCommands, err := c.commandRepo.FindExpired(ctx)
	if err != nil {
		c.logger.Error("failed to find expired commands", "error", err)
		return
	}

	if len(expiredCommands) == 0 {
		return
	}

	c.logger.Info("found expired commands", "count", len(expiredCommands))

	for _, cmd := range expiredCommands {
		c.handleExpiredCommand(ctx, cmd, expiryReasonCommand)
	}
}

// checkAndExpireQueuedPlatformJobs expires platform jobs that never got picked
// up out of the dispatch queue.
//
// This lives here, next to the tenant-command expiry, because it needs the same
// thing that expiry needs: a route back to the owning scan run.
// JobRecoveryController used to do it with a raw UPDATE, which reaped the row
// and told nobody — a platform job carries scan_run_id + step_key in its
// payload, and without OnStepFailed the step sat 'queued' until
// ScanTimeoutController reported a generic timeout minutes or hours later.
func (c *ExpirationChecker) checkAndExpireQueuedPlatformJobs() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	jobs, err := c.commandRepo.FindQueueExpiredPlatformJobs(ctx, c.maxQueueMinutes)
	if err != nil {
		c.logger.Error("failed to find queue-expired platform jobs", "error", err)
		return
	}

	if len(jobs) == 0 {
		return
	}

	c.logger.Info("found platform jobs expired in queue",
		"count", len(jobs), "max_queue_minutes", c.maxQueueMinutes)

	for _, cmd := range jobs {
		c.handleExpiredCommand(ctx, cmd, expiryReasonQueue)
	}
}

// expiryReason carries the message and code handed to scanrun.OnStepFailed, so
// the run records why the step died rather than a generic timeout.
type expiryReason struct {
	errorMessage string
	code         string
}

var (
	expiryReasonCommand = expiryReason{
		errorMessage: "Command expired without being executed",
		code:         "COMMAND_EXPIRED",
	}
	expiryReasonQueue = expiryReason{
		errorMessage: "Platform job expired in queue without being dispatched",
		code:         "PLATFORM_JOB_EXPIRED_IN_QUEUE",
	}
)

func (c *ExpirationChecker) handleExpiredCommand(ctx context.Context, cmd *commanddom.Command, reason expiryReason) {
	// Expire only if the row still matches the snapshot FindExpired returned.
	// A sensor may have picked the command up or finished it since, and every
	// API replica runs this checker over the same rows: an unconditional write
	// put a running/completed command back to 'expired' and failed its scan workflow
	// step once per replica.
	expirer, ok := c.commandRepo.(commanddom.ConditionalExpirer)
	if !ok {
		c.logger.Error("command repository cannot expire conditionally; not expiring",
			"command_id", cmd.ID.String())
		return
	}
	reason = c.refusalExpiry(ctx, cmd, reason)
	won, err := expirer.ExpireIfUnchanged(ctx, cmd, truncateUTF8(reason.errorMessage, MaxFailErrorMessageBytes))
	if err != nil {
		c.logger.Error("failed to update expired command", "command_id", cmd.ID.String(), "error", err)
		return
	}
	if !won {
		c.logger.Debug("command changed since it was found expired; leaving it",
			"command_id", cmd.ID.String(), "reason", reason.code)
		return
	}
	cmd.Expire()
	cmd.ErrorMessage = reason.errorMessage
	metrics.

		// Record metric
		CommandsExpired.
		WithLabelValues().Inc()
	metrics.CommandsTotal.
		WithLabelValues(string(cmd.Type), "expired").Inc()

	c.logger.Info("command expired", "command_id", cmd.ID.String(), "reason", reason.code)

	// Trigger scan workflow failure if this is a scan workflow command
	if c.scanRunService != nil {
		c.triggerScanRunExpired(ctx, cmd, reason)
	}
}

// refusalExpiry is the expiry reason of a command that waited for an
// eligible sensor after sensors refused it (refusal.go): the refusals, the
// target and where each refusing sensor's local policy is edited, under the
// policy-refusal code, instead of a bare "expired". Any other command keeps
// reason.
func (c *ExpirationChecker) refusalExpiry(ctx context.Context, cmd *commanddom.Command, reason expiryReason) expiryReason {
	store, ok := c.commandRepo.(commanddom.RefusalStore)
	if !ok || reason.code != expiryReasonCommand.code {
		return reason
	}
	refusals, err := store.CommandRefusals(ctx, cmd.TenantID, cmd.ID)
	if err != nil || len(refusals) == 0 {
		return reason
	}
	return expiryReason{
		errorMessage: "No eligible sensor took the job before its wait ended: " + RefusalFailureReason(cmd.Payload, refusals, cmd.IsPlatformJob),
		code:         scanrundom.FailurePolicyRefused,
	}
}

func (c *ExpirationChecker) triggerScanRunExpired(ctx context.Context, cmd *commanddom.Command, reason expiryReason) {
	// Parse command payload to get scan workflow info
	var payload struct {
		ScanRunID string `json:"scan_run_id"`
		StepKey   string `json:"step_key"`
	}

	if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
		return // Not a scan workflow command
	}

	if payload.ScanRunID == "" || payload.StepKey == "" {
		return
	}

	// Trigger step failure with timeout error
	if err := c.scanRunService.OnStepFailed(ctx, cmd.TenantID, payload.ScanRunID, payload.StepKey, reason.errorMessage, reason.code); err != nil {
		c.logger.Error("failed to trigger pipeline expiration",
			"scan_run_id", payload.ScanRunID,
			"step_key", payload.StepKey,
			"error", err,
		)
	}
}
