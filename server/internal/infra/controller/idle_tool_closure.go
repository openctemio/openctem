package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/internal/app/closuremode"
)

// IdleToolClosureController puts findings that only an idle tool still sees
// on Ready to close (docs/architecture/finding-closure.md).
type IdleToolClosureController struct {
	store   closuremode.IdleToolStore
	decider closuremode.Decider
}

// NewIdleToolClosureController creates the controller.
func NewIdleToolClosureController(store closuremode.IdleToolStore, decider closuremode.Decider) *IdleToolClosureController {
	return &IdleToolClosureController{store: store, decider: decider}
}

// Name returns the controller name.
func (c *IdleToolClosureController) Name() string { return "idle-tool-closure" }

// Interval returns how often the controller runs.
func (c *IdleToolClosureController) Interval() time.Duration { return 6 * time.Hour }

// Exclusive: one replica runs it at a time.
func (c *IdleToolClosureController) Exclusive() bool { return true }

// Reconcile runs one pass.
func (c *IdleToolClosureController) Reconcile(ctx context.Context) (int, error) {
	return c.decider.ProposeIdleTools(ctx, c.store, time.Now().UTC())
}
