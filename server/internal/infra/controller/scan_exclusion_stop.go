package controller

// The exclusion stop controller (docs/architecture/active-probe-gate.md,
// "Running jobs"): running probing jobs an exclusion now covers go back to
// the queue and their sensor is told to stop.

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// ExcludedWorkStopper is the command service's pass.
type ExcludedWorkStopper interface {
	StopExcludedWork(ctx context.Context) (int, error)
}

// ScanExclusionStopController runs StopExcludedWork periodically.
type ScanExclusionStopController struct {
	stopper  ExcludedWorkStopper
	interval time.Duration
	logger   *logger.Logger
}

// NewScanExclusionStopController creates the controller (interval 0: 30s).
func NewScanExclusionStopController(s ExcludedWorkStopper, interval time.Duration, log *logger.Logger) *ScanExclusionStopController {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if log == nil {
		log = logger.NewNop()
	}
	return &ScanExclusionStopController{stopper: s, interval: interval, logger: log}
}

// Name returns the controller name.
func (c *ScanExclusionStopController) Name() string { return "scan-exclusion-stop" }

// Interval returns the reconciliation interval.
func (c *ScanExclusionStopController) Interval() time.Duration { return c.interval }

// Reconcile makes one pass.
func (c *ScanExclusionStopController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.stopper.StopExcludedWork(ctx)
	if err != nil {
		c.logger.Error("exclusion stop pass failed", "error", err)
		return n, err
	}
	if n > 0 {
		c.logger.Info("running jobs stopped: an exclusion covers them", "count", n)
	}
	return n, nil
}
