package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// threatAlertResponseJoiner is the slice of *threatresponse.Service this
// controller drives.
type threatAlertResponseJoiner interface {
	AutoJoin(ctx context.Context) (int, error)
}

// ThreatAlertResponseController adds the later matches of a threat alert to
// the tasks of its response (docs/architecture/emerging-threat-alerts.md,
// "Start response"): a finding joins its owner's open task, a new owner
// gets a new task in the response's campaign. Tenants with remediation off
// are skipped.
type ThreatAlertResponseController struct {
	svc      threatAlertResponseJoiner
	interval time.Duration
	logger   *logger.Logger
}

// NewThreatAlertResponseController creates the controller. A non-positive
// interval falls back to 10 minutes.
func NewThreatAlertResponseController(svc threatAlertResponseJoiner, interval time.Duration, log *logger.Logger) *ThreatAlertResponseController {
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	return &ThreatAlertResponseController{svc: svc, interval: interval, logger: log}
}

// Name returns the controller name.
func (c *ThreatAlertResponseController) Name() string { return "threat-alert-responses" }

// Interval returns how often the pass runs.
func (c *ThreatAlertResponseController) Interval() time.Duration { return c.interval }

// Reconcile runs one auto-join pass.
func (c *ThreatAlertResponseController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.svc.AutoJoin(ctx)
	if err != nil {
		return 0, err
	}
	if n > 0 && c.logger != nil {
		c.logger.Debug("threat alert responses auto join", "joined", n)
	}
	return n, nil
}
