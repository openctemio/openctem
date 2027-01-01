package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerAIUndoRoutes wires undo of the changes an AI application made
// (docs/specs/ai-acts.md, "Undo"). No module or AI gate: what AI did can be
// taken back after AI is turned off. The route asks for a right that may move
// or assign a finding, or change its severity; the service asks per finding which one that change
// needs, and only the caller's own changes are found.
func registerAIUndoRoutes(router Router, h *handler.AIUndoHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/ai-work", func(r Router) {
		r.POST("/runs/{id}/undo", h.Undo,
			middleware.RequireAny(permission.FindingsStatus, permission.FindingsFixApply, permission.FindingsAssign, permission.FindingsSeverity))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}
