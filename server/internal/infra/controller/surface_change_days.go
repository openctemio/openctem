package controller

// The stored daily totals of the attack surface changes
// (docs/rfcs/RFC-080-attack-surface-changes-and-digest.md): every ten minutes,
// one replica stores the days of the organizations that do not have yesterday
// yet. An organization with the attack-surface module off is skipped.

import (
	"context"
	"errors"
	"time"

	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SurfaceChangeDaysStore is the storage of the controller
// (*postgres.EASMChangeRepository).
type SurfaceChangeDaysStore interface {
	ChangeDaysDueForPlatform(ctx context.Context, at time.Time) ([]shared.ID, error)
	WriteChangeDays(ctx context.Context, tenantID shared.ID, at time.Time) error
}

const (
	surfaceChangeDaysInterval = 10 * time.Minute
	// surfaceChangeDaysBudget: no organization starts after it, so that the
	// last one ends inside the interval.
	surfaceChangeDaysBudget = 7 * time.Minute
)

// SurfaceChangeDaysController stores the days.
type SurfaceChangeDaysController struct {
	store   SurfaceChangeDaysStore
	modules ModuleGuard
	// last is the organization served last; the next tick starts after it, so
	// that slow or failing ones never keep the others waiting.
	last   shared.ID
	now    func() time.Time
	logger *logger.Logger
}

// NewSurfaceChangeDaysController creates the controller.
func NewSurfaceChangeDaysController(store SurfaceChangeDaysStore, modules ModuleGuard,
	log *logger.Logger) *SurfaceChangeDaysController {
	if log == nil {
		log = logger.NewNop()
	}
	return &SurfaceChangeDaysController{store: store, modules: modules, now: time.Now, logger: log}
}

// Name returns the controller name.
func (c *SurfaceChangeDaysController) Name() string { return "surface-change-days" }

// Interval returns the reconciliation interval.
func (c *SurfaceChangeDaysController) Interval() time.Duration { return surfaceChangeDaysInterval }

// Exclusive: one replica at a time.
func (c *SurfaceChangeDaysController) Exclusive() bool { return true }

// Reconcile stores the days of each due organization and returns how many it
// stored. One that fails stays due and is tried again on the next tick.
func (c *SurfaceChangeDaysController) Reconcile(ctx context.Context) (int, error) {
	start := c.now()
	due, err := c.store.ChangeDaysDueForPlatform(ctx, start)
	if err != nil {
		return 0, err
	}
	stored := 0
	var failed []error
	modules := newTenantModuleCache(c.modules)
	for _, id := range rotateAfter(due, c.last) {
		at := c.now()
		if ctx.Err() != nil || at.Sub(start) >= surfaceChangeDaysBudget {
			break
		}
		c.last = id
		if modules.disabled(ctx, id.String(), moduledom.ModuleAttackSurface) {
			continue
		}
		if err := c.store.WriteChangeDays(ctx, id, at); err != nil {
			c.logger.Error("surface change days failed", "tenant_id", id.String(), "error", err)
			failed = append(failed, err)
			continue
		}
		stored++
	}
	return stored, errors.Join(failed...)
}
