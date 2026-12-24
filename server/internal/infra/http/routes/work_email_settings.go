package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerWorkEmailSettingsRoutes wires whether the organization e-mails
// people about their own work: owners and administrators with settings:read to
// read and settings:write to change; audited. The tenant is the token's.
func registerWorkEmailSettingsRoutes(router Router, h *handler.WorkEmailSettingsHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/work-email", func(r Router) {
		r.GET("/", h.Get, middleware.RequireAdmin(), middleware.Require(permission.SettingsRead))
		r.PUT("/", h.Update, middleware.RequireAdmin(), middleware.Require(permission.SettingsWrite))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}
