package controller

// Domain registration expiry (docs/architecture/easm-domain-expiry.md).

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/internal/app/domainexpiry"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// DomainExpiryChecker judges the domain registrations of one tenant.
type DomainExpiryChecker interface {
	CheckTenant(ctx context.Context, tenantID shared.ID) (domainexpiry.Result, error)
}

// DomainExpiryController runs the check every hour for every active tenant
// with the attack-surface module. A tenant that fails is logged and skipped.
type DomainExpiryController struct {
	checker DomainExpiryChecker
	tenants tenant.Repository
	modules ModuleGuard
	logger  *logger.Logger
}

// NewDomainExpiryController creates the controller.
func NewDomainExpiryController(c DomainExpiryChecker, tenants tenant.Repository, modules ModuleGuard, log *logger.Logger) *DomainExpiryController {
	return &DomainExpiryController{checker: c, tenants: tenants, modules: modules, logger: log.With("controller", "domain-expiry")}
}

// Name implements Controller.
func (c *DomainExpiryController) Name() string { return "domain-expiry" }

// Interval implements Controller.
func (c *DomainExpiryController) Interval() time.Duration { return time.Hour }

// Reconcile implements Controller. Returns how many tenants were checked.
func (c *DomainExpiryController) Reconcile(ctx context.Context) (int, error) {
	ids, err := c.tenants.ListActiveTenantIDs(ctx)
	if err != nil {
		return 0, err
	}
	modules := newTenantModuleCache(c.modules)
	checked := 0
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return checked, err
		}
		if modules.disabled(ctx, id.String(), moduledom.ModuleAttackSurface) {
			continue
		}
		if _, err := c.checker.CheckTenant(ctx, id); err != nil {
			c.logger.Warn("domain expiry check failed; continuing", "tenant_id", id.String(), "error", err)
			continue
		}
		checked++
	}
	return checked, nil
}
