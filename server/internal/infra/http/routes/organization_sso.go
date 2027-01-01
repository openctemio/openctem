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
	// Test sign-ins: ten a person and thirty an organization in ten minutes.
	// Turning on reads a typed code: ten a person.
	ssoPersonBurst       = 10
	ssoOrganizationBurst = 30
	ssoWindowSeconds     = 600
)

// registerOrganizationSSORoutes wires an organization's own sign-in settings
// (docs/specs/organization-sign-in-own-provider.md). The organization is the
// one of the session; no path names it.
func registerOrganizationSSORoutes(router Router, h *handler.OrganizationSSOHandler, authMiddleware, userSyncMiddleware Middleware, log *logger.Logger) {
	if h == nil {
		return
	}
	limiter := func(burst int) *middleware.RateLimiter {
		return middleware.NewRateLimiter(&config.RateLimitConfig{
			Enabled: true, RequestsPerSec: float64(burst) / ssoWindowSeconds, Burst: burst, CleanupInterval: time.Minute,
		}, log)
	}
	disconnects := middleware.NewRateLimiter(&config.RateLimitConfig{
		Enabled: true, RequestsPerSec: ssoDisconnectRPS, Burst: ssoDisconnectBurst, CleanupInterval: time.Minute,
	}, log)
	tests, organizationTests, turnOns := limiter(ssoPersonBurst), limiter(ssoOrganizationBurst), limiter(ssoPersonBurst)
	router.Group("/api/v1/organization/settings/sso", func(r Router) {
		r.GET("/", h.Get, middleware.RequireAdmin())
		r.GET("/connections/{id}/removal", h.Removal, middleware.RequireOwner())
		r.POST("/connections/{id}/disconnect", h.Disconnect, middleware.RequireOwner(), disconnects.UserMiddleware())

		// Preparing is an administrator's act behind a recent second factor.
		// Turning on is an owner's, and carries its own proof in the body.
		r.POST("/drafts", h.CreateDraft, middleware.RequireAdmin(), requireStepUp())
		r.PUT("/drafts/{draft_id}", h.EditDraft, middleware.RequireAdmin(), requireStepUp())
		r.DELETE("/drafts/{draft_id}", h.DiscardDraft, middleware.RequireAdmin(), requireStepUp())
		r.POST("/drafts/{draft_id}/tests", h.StartDraftTest, middleware.RequireAdmin(), requireStepUp(),
			tests.UserMiddleware(), organizationTests.TenantMiddleware())
		r.GET("/draft-tests/{test_id}", h.DraftTestResult, middleware.RequireAdmin())
		r.GET("/drafts/{draft_id}/review", h.Review, middleware.RequireOwner())
		r.POST("/drafts/{draft_id}/reject", h.SendBack, middleware.RequireOwner(), requireStepUp())
		r.POST("/drafts/{draft_id}/turn-on", h.TurnOn, middleware.RequireOwner(), turnOns.UserMiddleware())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}
