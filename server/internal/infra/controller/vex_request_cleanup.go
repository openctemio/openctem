package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// VEXRequestSettler closes waiting false-positive requests no VEX statement
// backs any more (internal/app/vex).
type VEXRequestSettler interface {
	WithdrawUnbackedRequests(ctx context.Context, limit int) (int, error)
}

// VEXRequestCleanupController closes, once a day, the requests that were left
// waiting when their statement went away. A statement that is deleted, ends or
// changes now closes its own requests; this finds the older ones.
type VEXRequestCleanupController struct {
	settler VEXRequestSettler
	logger  *logger.Logger
}

// vexRequestCleanupBatch is how many requests one batch reads.
const vexRequestCleanupBatch = 200

// NewVEXRequestCleanupController creates the controller.
func NewVEXRequestCleanupController(s VEXRequestSettler, log *logger.Logger) *VEXRequestCleanupController {
	if log == nil {
		log = logger.NewNop()
	}
	return &VEXRequestCleanupController{settler: s, logger: log}
}

// Name implements Controller.
func (c *VEXRequestCleanupController) Name() string { return "vex-request-cleanup" }

// Interval implements Controller.
func (c *VEXRequestCleanupController) Interval() time.Duration { return 24 * time.Hour }

// Reconcile implements Controller.
func (c *VEXRequestCleanupController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.settler.WithdrawUnbackedRequests(ctx, vexRequestCleanupBatch)
	if err != nil {
		c.logger.Error("vex request cleanup failed", "error", err)
		return n, err
	}
	if n > 0 {
		c.logger.Info("vex requests without a statement closed", "count", n)
	}
	return n, nil
}
