package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// CertificateExpirySweeper judges stored certificate end dates and returns
// how many exposures it resolved.
type CertificateExpirySweeper interface {
	Sweep(ctx context.Context) (int, error)
}

// CertificateExpiryController runs the daily step over stored certificate
// expiries (docs/architecture/easm.md, "Certificate exposures per host").
type CertificateExpiryController struct {
	sweeper  CertificateExpirySweeper
	interval time.Duration
	logger   *logger.Logger
}

// NewCertificateExpiryController builds the controller (interval 0 = 24 h).
func NewCertificateExpiryController(s CertificateExpirySweeper, interval time.Duration, log *logger.Logger) *CertificateExpiryController {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	return &CertificateExpiryController{sweeper: s, interval: interval, logger: log}
}

// Name is the controller's name.
func (c *CertificateExpiryController) Name() string { return "certificate-expiry" }

// Interval is the time between two runs.
func (c *CertificateExpiryController) Interval() time.Duration { return c.interval }

// Reconcile judges the stored expiries once.
func (c *CertificateExpiryController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.sweeper.Sweep(ctx)
	if n > 0 {
		c.logger.Info("stored certificate expiries judged", "resolved", n)
	}
	return n, err
}
