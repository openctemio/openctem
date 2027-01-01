package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerAccessReviewRoutes wires the review of who has access. Owner or
// administrator only, on top of the members permission: a member never lists
// their colleagues' rights. The review changes nobody's access.
func registerAccessReviewRoutes(router Router, h *handler.AccessReviewHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	admin := middleware.RequireAdmin()
	read := middleware.Require(permission.MembersRead)
	write := middleware.Require(permission.MembersWrite)
	exportRL := newAuthRateLimiter("access-review-export").TokenExchangeMiddleware()
	router.Group("/api/v1/organization/access-review", func(r Router) {
		r.GET("/current", h.Current, admin, read)
		r.POST("/", h.Start, admin, write)
		r.POST("/current/decisions", h.Decide, admin, write)
		r.POST("/current/finish", h.Finish, admin, write)
		// A list of everyone and their rights: re-verification and a limit.
		r.GET("/{id}/export.csv", h.Export, exportRL, admin, read, requireStepUpSensitive())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}
