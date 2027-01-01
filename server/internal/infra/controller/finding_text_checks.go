package controller

import (
	"context"
	"time"
)

// TextChecker finds which handwritten findings hide a value in their text.
type TextChecker interface {
	CheckTextsForPlatform(ctx context.Context) (int, error)
}

// FindingTextChecksController checks the handwritten findings a save did not
// check: those written before the check existed, imported or merged. Until
// then their description is not searched (finding-evidence.md).
type FindingTextChecksController struct {
	checker TextChecker
}

// NewFindingTextChecksController creates the controller.
func NewFindingTextChecksController(c TextChecker) *FindingTextChecksController {
	return &FindingTextChecksController{checker: c}
}

// Name returns the controller name.
func (c *FindingTextChecksController) Name() string { return "finding-text-checks" }

// Exclusive: with several API replicas exactly one runs it each tick.
func (c *FindingTextChecksController) Exclusive() bool { return true }

// Interval returns how often unchecked texts are looked for.
func (c *FindingTextChecksController) Interval() time.Duration { return 15 * time.Minute }

// ReconcileTimeout lets the first run finish a large installation.
func (c *FindingTextChecksController) ReconcileTimeout() time.Duration { return 30 * time.Minute }

// Reconcile checks every unchecked text.
func (c *FindingTextChecksController) Reconcile(ctx context.Context) (int, error) {
	return c.checker.CheckTextsForPlatform(ctx)
}
