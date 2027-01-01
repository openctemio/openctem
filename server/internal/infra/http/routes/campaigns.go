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
		// One address for every campaign: the kind of an id the caller may
		// read. Either kind's read permission opens the route (403 for every
		// id otherwise, so it says nothing about one); the handler then
		// answers one 404 for everything the caller may not read.
		r.GET("/{id}", h.Resolve, middleware.RequireAny(permission.PentestCampaignsRead, permission.RemediationRead))

		// Jobs. The route gate is either kind's permission; who may do what
		// with a job is decided in internal/app/campaignjob.
		read := middleware.RequireAny(permission.PentestCampaignsRead, permission.RemediationRead)
		write := middleware.RequireAny(permission.PentestCampaignsWrite, permission.RemediationWrite)
		r.GET("/{id}/work-summary", h.WorkSummary, read)
		r.GET("/{id}/work-items", h.ListJobs, read)
		r.POST("/{id}/work-items", h.CreateJobs, write)
		r.GET("/{id}/work-items/{wid}", h.GetJob, read)
		// Read gate on a write: the assignee, who may only read the campaign,
		// moves their job's state. Every other change is refused in the service.
		r.PATCH("/{id}/work-items/{wid}", h.UpdateJob, read)
		r.POST("/{id}/work-items/{wid}/findings", h.LinkJobFindings, write)
		r.DELETE("/{id}/work-items/{wid}/findings/{finding_id}", h.UnlinkJobFinding, write)
	}, tenantMiddlewares...)
}
