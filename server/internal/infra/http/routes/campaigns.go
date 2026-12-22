package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerCampaignRoutes registers the campaigns list across kinds
// (docs/architecture/campaigns.md). The route needs either kind's read
// permission; the handler then lists only the kinds the caller may read
// (permission and module each) with each kind's own visibility rule. No
// module gate on the route: it serves two modules and checks each.
func registerCampaignRoutes(router Router, h *handler.CampaignsHandler, authMiddleware, userSyncMiddleware Middleware) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/campaigns", func(r Router) {
		r.GET("/", h.List, middleware.RequireAny(permission.PentestCampaignsRead, permission.RemediationRead))
	}, tenantMiddlewares...)
}
