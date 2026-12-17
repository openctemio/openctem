package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerRuleSuggestionRoutes wires the suggested rules of the add-rule
// forms (docs/architecture/rule-suggestions.md): one read-only route per
// rule kind, gated by the read permission of that kind's rules.
func registerRuleSuggestionRoutes(router Router, h *handler.RuleSuggestionHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/rule-suggestions", func(r Router) {
		r.GET("/scan-approval", h.ScanApproval, middleware.Require(permission.ScansRead))
		r.GET("/group-scope", h.GroupScope, middleware.Require(permission.GroupsRead))
		r.GET("/license-policy", h.LicensePolicy, middleware.Require(permission.SettingsRead))
		r.GET("/scan-window", h.ScanWindow, middleware.Require(permission.ScansRead))
		r.GET("/sla-policy", h.SLAPolicy, middleware.Require(permission.SLARead))
		r.GET("/assignment", h.Assignment, middleware.Require(permission.AssignmentRulesRead))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}
