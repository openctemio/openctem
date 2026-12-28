package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aiagentwork"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AIAgentWorkSweeper ends the open work of connected AI agents that nobody can do
// any more (aiagentwork.Service.Sweep).
type AIAgentWorkSweeper interface {
	Sweep(ctx context.Context) (int, error)
}

// AIAgentWorkSweepController runs the sweep (docs/specs/agent-work.md). A
// disconnect and a change of the organization's policy end work at once; the
// sweep finds the rest: findings that were closed, hidden or deleted, people who
// left, and work nobody took for a week.
type AIAgentWorkSweepController struct {
	service  AIAgentWorkSweeper
	interval time.Duration
	logger   *logger.Logger
}

// NewAIAgentWorkSweepController creates the controller.
func NewAIAgentWorkSweepController(service AIAgentWorkSweeper, interval time.Duration, log *logger.Logger) *AIAgentWorkSweepController {
	if interval <= 0 {
		interval = time.Minute
	}
	if log == nil {
		log = logger.NewNop()
	}
	return &AIAgentWorkSweepController{service: service, interval: interval, logger: log}
}

// Name returns the controller name.
func (c *AIAgentWorkSweepController) Name() string { return "agent-work-sweep" }

// Interval returns the reconciliation interval.
func (c *AIAgentWorkSweepController) Interval() time.Duration { return c.interval }

// ReconcileTimeout gives each step of the sweep its own time, whatever the interval.
func (c *AIAgentWorkSweepController) ReconcileTimeout() time.Duration { return aiagentwork.SweepTime }

// Reconcile runs one sweep.
func (c *AIAgentWorkSweepController) Reconcile(ctx context.Context) (int, error) {
	if c.service == nil {
		return 0, nil
	}
	n, err := c.service.Sweep(ctx)
	if err != nil {
		c.logger.Error("agent work sweep failed", "error", logger.SanitizeError(err))
		return n, err
	}
	if n > 0 {
		c.logger.Info("agent work ended", "count", n)
	}
	return n, nil
}
