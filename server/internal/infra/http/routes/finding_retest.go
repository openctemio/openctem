package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerFindingRetestRoutes wires continuous retest (RFC-039) on its own
// /api/v1/findings/{id}/retests mount, on the token-tenant chain — which ends
// with DataScopeGuard, so a restricted member gets 404 for a finding outside
// their scope.
//
// "Retest now" needs findings:verify: a clean retest resolves the finding, the
// same segregation-of-duties permission a person needs to resolve it.
func registerFindingRetestRoutes(router Router, h *handler.FindingRetestHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/findings/{id}/retests", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.FindingsRead))
		r.POST("/", h.Request, middleware.Require(permission.FindingsVerify))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerFindingRetestCheckRoutes wires a finding's custom retest check
// (docs/architecture/finding-retest-checks.md) under /findings/{id}/**, so
// the finding data-scope route guard applies. Writing needs
// findings:retest_checks:write; approving an intrusive check is a scope
// decision (scope:approve) with a recent sign-in.
func registerFindingRetestCheckRoutes(router Router, h *handler.FindingRetestCheckHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/findings/{id}/retest-check", func(r Router) {
		r.GET("/", h.Get, middleware.Require(permission.FindingsRead))
		r.PUT("/", h.Put, middleware.Require(permission.FindingsRetestChecksWrite))
		r.DELETE("/", h.Delete, middleware.Require(permission.FindingsRetestChecksWrite))
		r.POST("/test", h.Validate, middleware.Require(permission.FindingsRetestChecksWrite))
		r.POST("/approve", h.Approve, middleware.Require(permission.ScopeApprove), requireStepUpSensitive())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerRetestSettingsRoutes wires the organization's auto-retest settings
// (RFC-039) under the token singleton /api/v1/organization: the tenant comes
// from the credential, never from the path (docs/architecture/api-conventions.md
// §2). Owner/admin only; changes are audited.
func registerRetestSettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/retest", func(r Router) {
		r.GET("/", h.GetRetestSettings, middleware.RequireAdmin())
		r.PUT("/", h.UpdateRetestSettings, middleware.RequireAdmin())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerClosureSettingsRoutes wires the organization's closing mode under
// the token singleton /api/v1/organization: the tenant comes from the
// credential, never from the path. Owner/admin only; the service asks for a
// recent re-authentication when a change loosens the policy, and for the
// owner when critical findings leave review. Changes are audited.
func registerClosureSettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/closure", func(r Router) {
		r.GET("/", h.GetClosureSettings, middleware.RequireAdmin())
		r.PUT("/", h.UpdateClosureSettings, middleware.RequireAdmin())
		r.DELETE("/pending", h.CancelPendingClosureSettings, middleware.RequireAdmin())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerVulnMatchingSettingsRoutes wires the organization's vulnerability
// matching policy (RFC-066 §9) under the token singleton
// /api/v1/organization. Owner/admin only; changes are audited.
func registerVulnMatchingSettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/vuln-matching", func(r Router) {
		r.GET("/", h.GetVulnMatchingSettings, middleware.RequireAdmin())
		r.PUT("/", h.UpdateVulnMatchingSettings, middleware.RequireAdmin())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerBranchStateSettingsRoutes wires how a finding's per-branch state
// is shown (docs/architecture/branch-only-findings.md) under the token
// singleton /api/v1/organization. settings:read to read; settings:write and
// the owner or administrator role to change; changes are audited.
func registerBranchStateSettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/branch-state", func(r Router) {
		r.GET("/", h.GetBranchStateSettings, middleware.Require(permission.SettingsRead))
		r.PUT("/", h.UpdateBranchStateSettings, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerLicensePolicySettingsRoutes wires the organization's license
// policy (RFC-070 §9) under the token singleton /api/v1/organization.
// settings:read / settings:write; changes are audited.
func registerLicensePolicySettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/license-policy", func(r Router) {
		r.GET("/", h.GetLicensePolicySettings, middleware.Require(permission.SettingsRead))
		r.PUT("/", h.UpdateLicensePolicySettings, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerAssetReconciliationSettingsRoutes wires which sources decide asset
// attributes (RFC-069) under the token singleton /api/v1/organization.
// Owner/admin only; changes are audited.
func registerAssetReconciliationSettingsRoutes(router Router, h *handler.TenantHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/asset-reconciliation", func(r Router) {
		r.GET("/", h.GetAssetReconciliationSettings, middleware.RequireAdmin())
		r.PUT("/", h.UpdateAssetReconciliationSettings, middleware.RequireAdmin())
		r.POST("/preview", h.PreviewAssetReconciliationSettings, middleware.RequireAdmin())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerScanGovernanceRoutes wires the organization's scan approval
// settings (RFC-073) under the token singleton /api/v1/organization. Reads:
// scans:read. The mode: owner only; the rules: owner or administrator; both
// need step-up re-authentication and a reason, and are audited.
func registerScanGovernanceRoutes(router Router, h *handler.ScanGovernanceHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/organization/settings/scan-governance", func(r Router) {
		r.GET("/", h.Get, middleware.Require(permission.ScansRead))
		r.PUT("/mode", h.UpdateMode, middleware.RequireOwner(), requireStepUpSensitive())
		r.PUT("/rules", h.UpdateRules, middleware.RequireAdmin(), requireStepUpSensitive())
		r.POST("/test", h.TestRules, middleware.RequireAdmin())
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerScanApprovalRoutes wires the scan approvals inbox and decisions
// (RFC-073). Reads: scans:read. Approve, reject and self-approve:
// scans:approve (the service checks the rule's approvers and that the
// requester never approves). Remind and withdraw: scans:write.
func registerScanApprovalRoutes(router Router, h *handler.ScanApprovalHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/scan-approvals", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ScansRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ScansRead))
		// Approving lets the scan send traffic to its targets, as approving a
		// scope target does: a recent sign-in.
		r.POST("/{id}/approve", h.Approve, middleware.Require(permission.ScansApprove), requireStepUpSensitive())
		r.POST("/{id}/reject", h.Reject, middleware.Require(permission.ScansApprove))
		r.POST("/{id}/self-approve", h.SelfApprove, middleware.Require(permission.ScansApprove))
		r.POST("/{id}/remind", h.Remind, middleware.Require(permission.ScansWrite))
		r.POST("/{id}/cancel", h.Cancel, middleware.Require(permission.ScansWrite))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}
