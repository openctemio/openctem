package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// SensorPauseExpirer records the sensor pauses that ran out
// (sensor.SensorService.ExpirePauses).
type SensorPauseExpirer interface {
	ExpirePauses(ctx context.Context, limit int) (int, error)
}

// SensorPauseExpiryController clears pauses whose end time has passed and
// records it. Sensors take work again without it: the dispatch queries read
// the clock themselves.
type SensorPauseExpiryController struct {
	service  SensorPauseExpirer
	interval time.Duration
	batch    int
	logger   *logger.Logger
}

// NewSensorPauseExpiryController creates the controller.
func NewSensorPauseExpiryController(service SensorPauseExpirer, interval time.Duration, batch int, log *logger.Logger) *SensorPauseExpiryController {
	return &SensorPauseExpiryController{service: service, interval: interval, batch: batch, logger: log}
}

// Name returns the controller name.
func (c *SensorPauseExpiryController) Name() string { return "sensor-pause-expiry" }

// Interval returns the reconciliation interval.
func (c *SensorPauseExpiryController) Interval() time.Duration { return c.interval }

// Reconcile records the pauses that are over.
func (c *SensorPauseExpiryController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.service.ExpirePauses(ctx, c.batch)
	if err != nil {
		c.logger.Error("sensor pause expiry failed", "error", err)
	}
	return n, err
}
