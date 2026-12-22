package controller

// Owner confirmation (docs/architecture/owner-confirmation.md): the daily
// job asks the owners of key assets to confirm they still own them. The
// controller ticks hourly; the store lets a tenant run at most once a day and
// the batch size spreads a big tenant over days. It never blocks, changes or
// removes anything on an asset: it only records the question and tells the
// owners, by name of asset, never by finding.

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/ownerconfirm"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ownerConfirmationTenantsPerTick caps the tenants one tick runs.
const ownerConfirmationTenantsPerTick = 50

var ownerConfirmationAsked = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: assetDomainMetricsNamespace, Subsystem: "owner_confirmation", Name: "assets_total",
	Help: "Assets owners were asked about, or reminded of, by the daily owner confirmation job",
}, []string{"kind"})

// OwnerConfirmationStore is the store the controller drives.
type OwnerConfirmationStore interface {
	DueTenants(ctx context.Context, limit int) ([]ownerconfirm.TenantPolicy, error)
	Run(ctx context.Context, tenantID string, intervalDays, limit int) (ownerconfirm.Run, error)
	OwnerAssets(ctx context.Context, tenantID string, assetIDs []string) ([]ownerconfirm.OwnerAssets, error)
}

// OwnerConfirmationNotifier creates in-app notifications.
type OwnerConfirmationNotifier interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// OwnerConfirmationController runs the daily owner confirmation pass.
type OwnerConfirmationController struct {
	store    OwnerConfirmationStore
	notifier OwnerConfirmationNotifier
	interval time.Duration
	log      *logger.Logger
}

// NewOwnerConfirmationController creates the controller; interval 0 = 1 hour.
// A nil notifier records the questions without telling anyone.
func NewOwnerConfirmationController(store OwnerConfirmationStore, notifier OwnerConfirmationNotifier, interval time.Duration, log *logger.Logger) *OwnerConfirmationController {
	if interval <= 0 {
		interval = time.Hour
	}
	return &OwnerConfirmationController{store: store, notifier: notifier, interval: interval, log: log}
}

// Name returns the controller name.
func (c *OwnerConfirmationController) Name() string { return "owner-confirmation" }

// Interval returns the reconciliation interval.
func (c *OwnerConfirmationController) Interval() time.Duration { return c.interval }

// Reconcile runs every due tenant once. Returns the assets asked about.
func (c *OwnerConfirmationController) Reconcile(ctx context.Context) (int, error) {
	tenants, err := c.store.DueTenants(ctx, ownerConfirmationTenantsPerTick)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, t := range tenants {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		run, err := c.store.Run(ctx, t.ID, t.IntervalDays, ownerconfirm.BatchSize)
		if err != nil {
			// One tenant's failure does not stop the others; it is tried
			// again on the next tick.
			if c.log != nil {
				c.log.Warn("owner confirmation run failed", "tenant_id", t.ID, "error", logger.SanitizeError(err))
			}
			continue
		}
		if run.Skipped {
			continue
		}
		total += len(run.Asked)
		ownerConfirmationAsked.WithLabelValues("asked").Add(float64(len(run.Asked)))
		ownerConfirmationAsked.WithLabelValues("reminded").Add(float64(len(run.Reminded)))
		c.notify(ctx, t.ID, run.Asked, false)
		c.notify(ctx, t.ID, run.Reminded, true)
	}
	return total, nil
}

// notify sends each user owner one notice for the assets in ids. Group owners
// are not notified.
func (c *OwnerConfirmationController) notify(ctx context.Context, tenantID string, ids []string, reminder bool) {
	if c.notifier == nil || len(ids) == 0 {
		return
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return
	}
	owners, err := c.store.OwnerAssets(ctx, tenantID, ids)
	if err != nil {
		if c.log != nil {
			c.log.Warn("owner confirmation: list owners", "tenant_id", tenantID, "error", logger.SanitizeError(err))
		}
		return
	}
	for _, o := range owners {
		uid, err := shared.IDFromString(o.UserID)
		if err != nil {
			continue
		}
		title, body := ownerconfirm.AskNotice(o)
		if reminder {
			title, body = ownerconfirm.ReminderNotice(o)
		}
		if err := c.notifier.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tid, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeOwnerConfirmation, Severity: notificationdom.SeverityLow,
			Title: title, Body: body, ResourceType: "asset", URL: ownerconfirm.QueueURL,
		}); err != nil && c.log != nil {
			c.log.Warn("owner confirmation: notify owner", "tenant_id", tenantID, "error", logger.SanitizeError(err))
		}
	}
}
