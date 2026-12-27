package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerBusinessUnitRoutes registers business unit management routes.
func registerBusinessUnitRoutes(
	router Router,
	h *handler.BusinessUnitHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/business-units", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
		r.POST("/", h.Create, middleware.Require(permission.AssetsWrite))
		r.GET("/never-scanned", h.GetNeverScanned, middleware.Require(permission.AssetsRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.AssetsRead))
		r.PUT("/{id}", h.Update, middleware.Require(permission.AssetsWrite))
		// Deleting a business unit is owner/admin only (owner decision
		// 2026-10-02): members hold assets:write, and a delete drops the
		// unit's asset links and child hierarchy for the whole organization.
		r.DELETE("/{id}", h.Delete, middleware.RequireAdmin(), middleware.Require(permission.AssetsWrite))
		// A unit's criticality reaches every asset linked to it (and so the
		// priority of its findings): changing the links also needs the
		// permission that changes priority inputs. A criticality or parent
		// change in PUT is checked in the service.
		r.POST("/{id}/assets", h.AddAsset, middleware.Require(permission.AssetsWrite), middleware.Require(permission.PriorityRulesWrite))
		r.DELETE("/{id}/assets/{assetId}", h.RemoveAsset, middleware.Require(permission.AssetsWrite), middleware.Require(permission.PriorityRulesWrite))
	}, tenantMiddlewares...)
}
