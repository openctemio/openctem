package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// RefusedSignInPurger deletes refused sign-ins past their retention
// (refusedsignin.Service).
type RefusedSignInPurger interface {
	Purge(ctx context.Context) (int64, error)
}

// RefusedSignInRetentionController deletes refused sign-ins after 30 days
// (docs/specs/refused-sign-ins-stay-visible.md). It runs on one replica.
type RefusedSignInRetentionController struct {
	purger RefusedSignInPurger
	logger *logger.Logger
}

// NewRefusedSignInRetentionController creates the controller (hourly).
func NewRefusedSignInRetentionController(p RefusedSignInPurger, log *logger.Logger) *RefusedSignInRetentionController {
	if log == nil {
		log = logger.NewNop()
	}
	return &RefusedSignInRetentionController{purger: p, logger: log}
}

// Name returns the controller name.
func (c *RefusedSignInRetentionController) Name() string { return "refused-sign-in-retention" }

// Interval returns the reconciliation interval.
func (c *RefusedSignInRetentionController) Interval() time.Duration { return time.Hour }

// Exclusive runs the sweep on one replica only.
func (c *RefusedSignInRetentionController) Exclusive() bool { return true }

// Reconcile deletes the days that are no longer kept.
func (c *RefusedSignInRetentionController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.purger.Purge(ctx)
	if err != nil {
		c.logger.Error("refused sign-in retention failed", "error", err)
		return 0, err
	}
	if n > 0 {
		c.logger.Info("refused sign-ins purged", "count", n)
	}
	return int(n), nil
}
