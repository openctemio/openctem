package controller

import (
	"context"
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

// Reconcile tells the owners whose client secret reached a new notice level.
func (c *SSOSecretExpiryController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.sweeper.SweepSecretExpiry(ctx, time.Now().UTC())
	if err != nil {
		c.logger.Error("client secret expiry sweep failed", "error", err)
		return n, err
	}
	if n > 0 {
		c.logger.Info("client secret expiry notices sent", "providers", n)
	}
	return n, nil
}
