package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerAttachmentRoutes registers file attachment endpoints.
//
// Authorization: a route admits the pentest or the finding permission, and the
// handler decides which one the attachment's context needs:
//   - a manual, bug bounty or red team finding: findings:read to read,
//     findings:write to change, and the finding in the caller's data scope
//   - a pentest finding, a retest, a campaign, or no context:
//     pentest:findings:read or :write, then campaign membership or ownership
//   - storage settings: administrators
//
//nolint:cyclop // Route registration
func registerAttachmentRoutes(
	router Router,
	h *handler.AttachmentHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/attachments", func(r Router) {
		// List by context — requires read permission
		r.GET("/", h.List, middleware.RequireAny(permission.PentestFindingsRead, permission.FindingsRead))
		// Upload — requires write permission
		r.POST("/", h.Upload, middleware.RequireAny(permission.PentestFindingsWrite, permission.FindingsWrite))
		// Download — requires read permission (images served inline for markdown)
		r.GET("/{id}", h.Download, middleware.RequireAny(permission.PentestFindingsRead, permission.FindingsRead))
		// Short-lived signed URL in the bucket — same permission and checks as download
		r.GET("/{id}/signed-url", h.DownloadURL, middleware.RequireAny(permission.PentestFindingsRead, permission.FindingsRead))
		// Delete — requires write permission
		r.DELETE("/{id}", h.Delete, middleware.RequireAny(permission.PentestFindingsWrite, permission.FindingsWrite))
		// Link orphan attachments to a finding after creation
		r.POST("/link", h.LinkToContext, middleware.RequireAny(permission.PentestFindingsWrite, permission.FindingsWrite))
		// Storage config — admin only. Changing it (where evidence files go,
		// with which credentials) needs step-up.
		r.GET("/storage-config", h.GetStorageConfig, middleware.RequireAdmin())
		r.PATCH("/storage-config", h.UpdateStorageConfig, middleware.RequireAdmin(), requireStepUpSensitive())
	}, tenantMiddlewares...)
}
