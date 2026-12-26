package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerCompensatingControlRoutes registers compensating control CRUD routes.
func registerCompensatingControlRoutes(
	router Router,
	h *handler.CompensatingControlHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/compensating-controls", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.CompensatingControlsRead))
		r.POST("/", h.Create, middleware.Require(permission.CompensatingControlsWrite))
		r.GET("/{id}", h.Get, middleware.Require(permission.CompensatingControlsRead))
		r.PUT("/{id}", h.Update, middleware.Require(permission.CompensatingControlsWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.CompensatingControlsWrite))
		r.POST("/{id}/test", h.RecordTest, middleware.Require(permission.CompensatingControlsWrite))
		r.POST("/{id}/assets", h.LinkAssets, middleware.Require(permission.CompensatingControlsWrite))
		r.POST("/{id}/findings", h.LinkFindings, middleware.Require(permission.CompensatingControlsWrite))
	}, tenantMiddlewares...)
}

// registerAttackerProfileRoutes registers attacker profile CRUD routes.
func registerAttackerProfileRoutes(
	router Router,
	h *handler.AttackerProfileHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/attacker-profiles", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AttackerProfilesRead))
		r.POST("/", h.Create, middleware.Require(permission.AttackerProfilesWrite))
		r.GET("/{id}", h.Get, middleware.Require(permission.AttackerProfilesRead))
		r.PUT("/{id}", h.Update, middleware.Require(permission.AttackerProfilesWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.AttackerProfilesWrite))
	}, tenantMiddlewares...)
}

// registerThreatModelRoutes registers continuous threat-modeling routes.
//
// Permission decision: a dedicated ThreatModelsRead/Write permission would need a
// new permissions + role_permissions seed migration (see 000153_ctem_permissions),
// which is disproportionate for this step. Threat models are read-derived from
// the asset graph + findings, so we gate reads with AssetsRead and generation
// (a compute/write over that data) with AssetsWrite. Swap to a dedicated
// ctem:threat_models:* permission when that seed migration lands.
func registerThreatModelRoutes(
	router Router,
	h *handler.ThreatModelHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/threat-models", func(r Router) {
		// A threat model is a computed attack route: reading one needs
		// attack_surface:paths:read, generating one needs it with assets:write.
		r.GET("/", h.List, middleware.Require(permission.AttackPathsRead))
		// Generation reads the tenant's whole exposure graph, edges and
		// findings: it shares the per-tenant cap of the other heavy reads.
		r.POST("/generate", h.Generate, middleware.RequireAll(permission.AssetsWrite, permission.AttackPathsRead), heavyReads.Middleware())
		r.GET("/{id}", h.Get, middleware.Require(permission.AttackPathsRead))
		r.GET("/{id}/coverage", h.Coverage, middleware.Require(permission.AttackPathsRead))
	}, tenantMiddlewares...)
}

// registerBusinessServiceRoutes registers business service CRUD routes.
func registerBusinessServiceRoutes(
	router Router,
	h *handler.BusinessServiceHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/business-services", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.BusinessServicesRead))
		r.POST("/", h.Create, middleware.Require(permission.BusinessServicesWrite))
		r.GET("/{id}", h.Get, middleware.Require(permission.BusinessServicesRead))
		r.PUT("/{id}", h.Update, middleware.Require(permission.BusinessServicesWrite))
		// A service's criticality reaches every linked asset (and so the
		// priority of its findings): deleting a service and changing its
		// asset links also need the permission that changes priority
		// inputs. A criticality change in PUT is checked in the handler.
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.BusinessServicesWrite), middleware.Require(permission.PriorityRulesWrite))
		r.POST("/{id}/assets", h.LinkAsset, middleware.Require(permission.BusinessServicesWrite), middleware.Require(permission.PriorityRulesWrite))
		r.GET("/{id}/assets", h.ListAssets, middleware.Require(permission.BusinessServicesRead))
		r.DELETE("/{id}/assets/{assetId}", h.UnlinkAsset, middleware.Require(permission.BusinessServicesWrite), middleware.Require(permission.PriorityRulesWrite))
	}, tenantMiddlewares...)
}

// registerPriorityRuleRoutes registers priority override rule CRUD routes.
func registerPriorityRuleRoutes(
	router Router,
	h *handler.PriorityRuleHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/priority-rules", func(r Router) {
		// A rule re-classes findings across the whole tenant (it can lower a
		// class down to the platform floors), so every rule change needs a
		// recent sign-in (step-up), like other tenant-wide security settings.
		r.GET("/", h.List, middleware.Require(permission.PriorityRulesRead))
		r.POST("/", h.Create, middleware.Require(permission.PriorityRulesWrite), requireStepUpSensitive())
		// Dry-run a DRAFT rule against live findings — read-only evaluation, so it
		// takes the READ permission. Registered before "/{id}" (distinct static
		// path, no capture conflict).
		r.POST("/dry-run", h.DryRun, middleware.Require(permission.PriorityRulesRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.PriorityRulesRead))
		r.PUT("/{id}", h.Update, middleware.Require(permission.PriorityRulesWrite), requireStepUpSensitive())
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.PriorityRulesWrite), requireStepUpSensitive())
	}, tenantMiddlewares...)
}

// registerCTEMCycleRoutes registers CTEM cycle management routes.
func registerCTEMCycleRoutes(
	router Router,
	h *handler.CTEMCycleHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/ctem-cycles", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.CTEMCyclesRead))
		r.POST("/", h.Create, middleware.Require(permission.CTEMCyclesWrite))
		// Static /metrics/trend is registered before /{id}/... so it is
		// never shadowed by the {id} param route.
		r.GET("/metrics/trend", h.MetricsTrend, middleware.Require(permission.CTEMCyclesRead))
		r.GET("/{id}/metrics", h.GetMetrics, middleware.Require(permission.CTEMCyclesRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.CTEMCyclesRead))
		r.PUT("/{id}", h.Update, middleware.Require(permission.CTEMCyclesWrite))
		r.POST("/{id}/activate", h.Activate, middleware.Require(permission.CTEMCyclesWrite))
		r.POST("/{id}/start-review", h.StartReview, middleware.Require(permission.CTEMCyclesWrite))
		r.POST("/{id}/close", h.Close, middleware.Require(permission.CTEMCyclesWrite))
		// Feedback-to-scope: record scope-refinement notes at review/close.
		r.POST("/{id}/scope-refinement", h.UpdateScopeRefinement, middleware.Require(permission.CTEMCyclesWrite))
		r.GET("/{id}/scope", h.GetScope, middleware.Require(permission.CTEMCyclesRead))
		r.GET("/{id}/profiles", h.ListProfiles, middleware.Require(permission.CTEMCyclesRead))
		r.POST("/{id}/profiles", h.LinkProfile, middleware.Require(permission.CTEMCyclesWrite))
		r.DELETE("/{id}/profiles/{profileId}", h.UnlinkProfile, middleware.Require(permission.CTEMCyclesWrite))
	}, tenantMiddlewares...)
}

// registerScopingRoutes registers the Scoping overview. Like the Program
// Health scorecards it has no module gate: it only counts what the tenant's
// scoping registers hold, and reads assets (assets:read).
func registerScopingRoutes(
	router Router,
	h *handler.ScopingHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/scoping", func(r Router) {
		r.GET("/summary", h.GetSummary, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
}

// registerCycleSettingsRoutes wires the organization's CTEM cycle policy under
// the token singleton /api/v1/organization. Owner/admin only; audited.
func registerCycleSettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/cycles", func(r Router) {
		r.GET("/", h.GetCycleSettings, middleware.RequireAdmin())
		r.PUT("/", h.UpdateCycleSettings, middleware.RequireAdmin())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerSharedSensorsSettingsRoutes wires the organization's shared sensor
// opt-out (RFC-100 §5) under the token singleton /api/v1/organization. Owner
// or administrator reads; only the owner changes it; audited.
func registerSharedSensorsSettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/shared-sensors", func(r Router) {
		r.GET("/", h.GetSharedSensorsSettings, middleware.RequireAdmin())
		r.PUT("/", h.UpdateSharedSensorsSettings, middleware.RequireOwner())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerFindingViewSettingsRoutes wires the organization's findings
// work-view defaults (docs/architecture/findings-work-views.md) under the
// token singleton /api/v1/organization. Owner/admin only; audited.
func registerFindingViewSettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/finding-views", func(r Router) {
		r.GET("/", h.GetFindingViewSettings, middleware.RequireAdmin(), middleware.Require(permission.SettingsRead))
		r.PATCH("/", h.UpdateFindingViewSettings, middleware.RequireAdmin(), middleware.Require(permission.SettingsWrite))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerFindingCorrelationSettingsRoutes wires the organization's
// cross-rule correlation switches (research/134 section 12) under the token
// singleton /api/v1/organization. Owner/admin only; audited.
func registerFindingCorrelationSettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/finding-correlation", func(r Router) {
		r.GET("/", h.GetFindingCorrelationSettings, middleware.RequireAdmin(), middleware.Require(permission.SettingsRead))
		r.PATCH("/", h.UpdateFindingCorrelationSettings, middleware.RequireAdmin(), middleware.Require(permission.SettingsWrite))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerLastModelChangeRoute wires what the newest priority model did to the
// organization's open findings, under the token singleton
// /api/v1/organization. Owner/admin only; read only.
func registerLastModelChangeRoute(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/risk-scoring", func(r Router) {
		r.GET("/last-model-change", h.GetLastModelChange, middleware.RequireAdmin(), middleware.Require(permission.SettingsRead))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}
