package controller

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// SSOSecretExpirySweeper tells owners about expiring client secrets of their
// OIDC identity providers.
type SSOSecretExpirySweeper interface {
	SweepSecretExpiry(ctx context.Context, now time.Time) (int, error)
}

// SSOSecretExpiryController runs the client secret expiry sweep.
type SSOSecretExpiryController struct {
	sweeper  SSOSecretExpirySweeper
	drafts   SSOStaleDraftSweeper
	interval time.Duration
	logger   *logger.Logger
}

// NewSSOSecretExpiryController creates the controller.
func NewSSOSecretExpiryController(s SSOSecretExpirySweeper, interval time.Duration, log *logger.Logger) *SSOSecretExpiryController {
	return &SSOSecretExpiryController{sweeper: s, interval: interval, logger: log}
}

// Name returns the controller name.
func (c *SSOSecretExpiryController) Name() string { return "sso-secret-expiry" }

// Exclusive: one API replica at a time (controller lease), or the owners would
// be told twice.
func (c *SSOSecretExpiryController) Exclusive() bool { return true }

// Interval returns the reconciliation interval.
func (c *SSOSecretExpiryController) Interval() time.Duration { return c.interval }

// Reconcile tells the owners whose client secret reached a new notice level,
// then throws away stale setups. Neither sweep waits on the other.
func (c *SSOSecretExpiryController) Reconcile(ctx context.Context) (int, error) {
	now := time.Now().UTC()
	n, err := c.sweeper.SweepSecretExpiry(ctx, now)
	if err != nil {
		c.logger.Error("client secret expiry sweep failed", "error", err)
	} else if n > 0 {
		c.logger.Info("client secret expiry notices sent", "providers", n)
	}
	if c.drafts == nil {
		return n, err
	}
	removed, derr := c.drafts.SweepStaleDrafts(ctx, now)
	if derr != nil {
		c.logger.Error("stale sign-in setup sweep failed", "error", derr)
	}
	return n + removed, errors.Join(err, derr)
}

// SSOStaleDraftSweeper throws away sign-in setups nobody has touched for a
// long time.
type SSOStaleDraftSweeper interface {
	SweepStaleDrafts(ctx context.Context, now time.Time) (int, error)
}

// SweepDraftsWith adds the stale setup sweep to each run.
func (c *SSOSecretExpiryController) SweepDraftsWith(d SSOStaleDraftSweeper) { c.drafts = d }
