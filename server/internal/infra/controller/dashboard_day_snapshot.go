package controller

// The daily snapshot of the open findings (docs/architecture/dashboards.md,
// "Daily snapshot"): every ten minutes, one replica stores the day of the
// organizations that do not have it yet, and in the last hour of the UTC day
// stores it again as the day's close.

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// DashboardDaySnapshotStore is the storage of the controller
// (*postgres.DashboardFactsRepository).
type DashboardDaySnapshotStore interface {
	DaySnapshotsDueForPlatform(ctx context.Context, at time.Time) ([]shared.ID, error)
	WriteDaySnapshot(ctx context.Context, tenantID shared.ID, at time.Time) (int, error)
}

const (
	dashboardDayInterval = 10 * time.Minute
	// dashboardDayBudget: no organization starts after it, so that the last
	// one ends inside the interval.
	dashboardDayBudget = 7 * time.Minute
)

// DashboardDaySnapshotController stores the days.
type DashboardDaySnapshotController struct {
	store DashboardDaySnapshotStore
	// last is the organization served last; the next tick starts after it, so
	// that slow or failing ones never keep the others waiting.
	last   shared.ID
	now    func() time.Time
	logger *logger.Logger
}

// NewDashboardDaySnapshotController creates the controller.
func NewDashboardDaySnapshotController(store DashboardDaySnapshotStore, log *logger.Logger) *DashboardDaySnapshotController {
	if log == nil {
		log = logger.NewNop()
	}
	return &DashboardDaySnapshotController{store: store, now: time.Now, logger: log}
}

// Name returns the controller name.
func (c *DashboardDaySnapshotController) Name() string { return "dashboard-day-snapshot" }

// Interval returns the reconciliation interval.
func (c *DashboardDaySnapshotController) Interval() time.Duration { return dashboardDayInterval }

// Exclusive: one replica at a time.
func (c *DashboardDaySnapshotController) Exclusive() bool { return true }

// Reconcile stores the day of each due organization and returns how many it
// stored. One that fails stays due and is tried again on the next tick.
func (c *DashboardDaySnapshotController) Reconcile(ctx context.Context) (int, error) {
	start := c.now()
	due, err := c.store.DaySnapshotsDueForPlatform(ctx, start)
	if err != nil {
		return 0, err
	}
	stored := 0
	var failed []error
	for _, id := range rotateAfter(due, c.last) {
		at := c.now()
		if ctx.Err() != nil || at.Sub(start) >= dashboardDayBudget {
			break
		}
		c.last = id
		n, err := c.store.WriteDaySnapshot(ctx, id, at)
		if err != nil {
			c.logger.Error("dashboard day snapshot failed", "tenant_id", id.String(), "error", err)
			failed = append(failed, err)
			continue
		}
		if n > 0 {
			stored++
		}
	}
	return stored, errors.Join(failed...)
}
