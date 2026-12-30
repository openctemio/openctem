package routes

import (
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Each person gets ten disconnects in ten minutes: every one reads a typed
// proof.
const (
	ssoDisconnectBurst = 10
	ssoDisconnectRPS   = float64(ssoDisconnectBurst) / 600
)

// registerOrganizationSSORoutes wires an organization's own sign-in settings
// (docs/specs/organization-sign-in-own-provider.md). The organization is the
// one of the session; no path names it.
func registerOrganizationSSORoutes(router Router, h *handler.OrganizationSSOHandler, authMiddleware, userSyncMiddleware Middleware, log *logger.Logger) {
	if h == nil {
		return
	}
	disconnects := middleware.NewRateLimiter(&config.RateLimitConfig{
		Enabled: true, RequestsPerSec: ssoDisconnectRPS, Burst: ssoDisconnectBurst, CleanupInterval: time.Minute,
	}, log)
	router.Group("/api/v1/organization/settings/sso", func(r Router) {
		r.GET("/", h.Get, middleware.RequireAdmin())
		r.GET("/connections/{connection_id}/removal", h.Removal, middleware.RequireOwner())
		r.POST("/connections/{connection_id}/disconnect", h.Disconnect, middleware.RequireOwner(), disconnects.UserMiddleware())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}
