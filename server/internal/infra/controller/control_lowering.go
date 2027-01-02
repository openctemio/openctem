package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// ControlLoweringRunner sends the notices of the compensating control notice
// period and applies its end (controllowering.Service).
type ControlLoweringRunner interface {
	Run(ctx context.Context, now time.Time) (int, error)
}

// ControlLoweringController runs it every hour, on one server at a time.
type ControlLoweringController struct {
	service ControlLoweringRunner
	logger  *logger.Logger
}

// NewControlLoweringController creates the controller.
func NewControlLoweringController(service ControlLoweringRunner, log *logger.Logger) *ControlLoweringController {
	if log == nil {
		log = logger.NewNop()
	}
	return &ControlLoweringController{service: service, logger: log}
}

// Name returns the controller name.
func (c *ControlLoweringController) Name() string { return "control-lowering" }

// Interval returns the reconciliation interval.
func (c *ControlLoweringController) Interval() time.Duration { return time.Hour }

// Exclusive runs it on one server at a time.
func (c *ControlLoweringController) Exclusive() bool { return true }

// Reconcile does the work that is due.
func (c *ControlLoweringController) Reconcile(ctx context.Context) (int, error) {
	if c.service == nil {
		return 0, nil
	}
	n, err := c.service.Run(ctx, time.Now().UTC())
	if err != nil {
		c.logger.Error("control lowering run failed", "error", err)
	}
	return n, err
}
