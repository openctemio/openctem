package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// AgentWorkSweeper ends the open work of connected AI agents that nobody can do
// any more (agentwork.Service.Sweep).
type AgentWorkSweeper interface {
	Sweep(ctx context.Context) (int, error)
}

// AgentWorkSweepController runs the sweep (docs/specs/agent-work.md). A
// disconnect and a change of the organization's policy end work at once; the
// sweep finds the rest: findings that were closed, hidden or deleted, people who
// left, and work nobody took for a week.
type AgentWorkSweepController struct {
	service  AgentWorkSweeper
	interval time.Duration
	logger   *logger.Logger
}

// NewAgentWorkSweepController creates the controller.
func NewAgentWorkSweepController(service AgentWorkSweeper, interval time.Duration, log *logger.Logger) *AgentWorkSweepController {
	if interval <= 0 {
		interval = time.Minute
	}
	if log == nil {
		log = logger.NewNop()
	}
	return &AgentWorkSweepController{service: service, interval: interval, logger: log}
}

// Name returns the controller name.
func (c *AgentWorkSweepController) Name() string { return "agent-work-sweep" }

// Interval returns the reconciliation interval.
func (c *AgentWorkSweepController) Interval() time.Duration { return c.interval }

// Reconcile runs one sweep.
func (c *AgentWorkSweepController) Reconcile(ctx context.Context) (int, error) {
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
