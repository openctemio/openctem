package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// StoredFindingSweeper screens stored findings and returns how many it held.
type StoredFindingSweeper interface {
	Sweep(ctx context.Context) (int, error)
}

// StoredFindingScreenController runs the screen of stored findings
// (docs/architecture/held-findings.md, "Stored findings").
type StoredFindingScreenController struct {
	sweeper  StoredFindingSweeper
	interval time.Duration
	logger   *logger.Logger
}

// NewStoredFindingScreenController builds the controller (interval 0 = 24 h).
func NewStoredFindingScreenController(s StoredFindingSweeper, interval time.Duration, log *logger.Logger) *StoredFindingScreenController {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	return &StoredFindingScreenController{sweeper: s, interval: interval, logger: log}
}

// Name is the controller's name.
func (c *StoredFindingScreenController) Name() string { return "stored-finding-screen" }

// Interval is the time between two runs.
func (c *StoredFindingScreenController) Interval() time.Duration { return c.interval }

// Reconcile screens the stored findings once.
func (c *StoredFindingScreenController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.sweeper.Sweep(ctx)
	if n > 0 {
		c.logger.Info("stored findings held for a check", "count", n)
	}
	return n, err
}
