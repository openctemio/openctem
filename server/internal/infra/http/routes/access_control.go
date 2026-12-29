package routes

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// requireForTeamContents gates POST /groups when the body carries the team's
// access or members: access asks what PUT /groups/{id}/access asks (the
// permission to hand out roles, then step-up), members what adding them asks.
// The body is read, then restored for the handler, and decoded as the handler
// decodes it. A body that cannot be decoded passes: the handler rejects it.
func requireForTeamContents() Middleware {
	assign := middleware.RequireAll(permission.RolesAssign, permission.GroupsWrite)
	stepUp := requireStepUpSensitive()
	manage := middleware.Require(permission.GroupsMembers)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err != nil {
				apierror.BadRequest("Invalid request body").WriteJSON(w)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			var req struct {
				Access  *accesscontrol.NewTeamAccess  `json:"access"`
				Members []accesscontrol.NewTeamMember `json:"members"`
			}
			h := next
			if json.NewDecoder(bytes.NewReader(body)).Decode(&req) == nil {
				if req.Access.Grants() {
					h = assign(stepUp(h))
				}
				if len(req.Members) > 0 {
					h = manage(h)
				}
			}
			h.ServeHTTP(w, r)
		})
	}
}

// registerGroupRoutes registers access control group endpoints.
// Groups organize users and carry data scope (which assets members see);
// permissions come only from roles.
// Tenant context is obtained from JWT token (same pattern as other handlers).
func registerGroupRoutes(
	router Router,
	h *handler.GroupHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token (same as other routes)
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Groups API
	router.Group("/api/v1/groups", func(r Router) {
		// List and create groups
		r.GET("/", h.ListGroups, middleware.Require(permission.GroupsRead))
		r.POST("/", h.CreateGroup, middleware.Require(permission.GroupsWrite), requireForTeamContents())

		// Manual group sync trigger (rate limited: 5 req/min per user)
		syncRL := middleware.NewRateLimiter(&config.RateLimitConfig{
			Enabled:         true,
			RequestsPerSec:  5.0 / 60.0, // 5 requests per minute
			Burst:           2,
			CleanupInterval: 5 * time.Minute,
		}, nil)
		r.POST("/sync", h.TriggerSync, middleware.Require(permission.GroupsWrite), syncRL.Middleware())

		// Single group operations
		r.GET("/{groupId}", h.GetGroup, middleware.Require(permission.GroupsRead))
		r.PUT("/{groupId}", h.UpdateGroup, middleware.Require(permission.GroupsWrite))
		// Owner-only per CLAUDE.md §2-Layer Access Control: destructive
		// access-control operations (delete a group, delete a permission
		// set, delete an assignment rule) must not be available to
		// non-owner admins. Without this, an admin could nuke the access
		// model their own account depends on.
		r.DELETE("/{groupId}", h.DeleteGroup, middleware.RequireOwner(), middleware.Require(permission.GroupsDelete))

		// Group members
		r.GET("/{groupId}/members", h.ListMembers, middleware.Require(permission.GroupsRead))
		r.POST("/{groupId}/members", h.AddMember, middleware.Require(permission.GroupsMembers))
		r.PUT("/{groupId}/members/{userId}", h.UpdateMemberRole, middleware.Require(permission.GroupsMembers))
		r.PATCH("/{groupId}/members/{userId}", h.UpdateMemberAccess, middleware.Require(permission.GroupsMembers))
		r.DELETE("/{groupId}/members/{userId}", h.RemoveMember, middleware.Require(permission.GroupsMembers))

		// Team role bindings (decisions G1-G12): every active member holds the
		// bound custom roles. Binding is a grant: the service also applies
		// the grant ceiling, the scope cap and, for a privileged role, the
		// owner-only rule with step-up.
		r.GET("/{groupId}/roles", h.ListGroupRoles, middleware.RequireAll(permission.GroupsRead, permission.RolesRead))
		r.POST("/{groupId}/roles", h.BindGroupRole, middleware.RequireAll(permission.RolesAssign, permission.GroupsWrite), requireStepUpSensitive())
		r.DELETE("/{groupId}/roles/{roleId}", h.UnbindGroupRole, middleware.RequireAll(permission.RolesAssign, permission.GroupsWrite))

		// Team access presets (managed roles made from role templates, and the
		// scope mode). Setting them is a grant like binding a role; the
		// service also applies the owner-only rule with step-up for a team
		// with elevated access.
		r.GET("/{groupId}/access", h.GetTeamAccess, middleware.RequireAll(permission.GroupsRead, permission.RolesRead))
		r.PUT("/{groupId}/access", h.SetTeamAccess, middleware.RequireAll(permission.RolesAssign, permission.GroupsWrite), requireStepUpSensitive())
		r.POST("/{groupId}/access/upgrade", h.UpgradeTeamPreset, middleware.RequireAll(permission.RolesAssign, permission.GroupsWrite), requireStepUpSensitive())

		// Group asset ownership
		r.GET("/{groupId}/assets", h.ListGroupAssets, middleware.Require(permission.GroupsRead))
		r.POST("/{groupId}/assets", h.AssignAsset, middleware.RequireAll(permission.GroupsWrite, permission.GroupsAssets))
		r.POST("/{groupId}/assets/bulk", h.BulkAssignAssets, middleware.RequireAll(permission.GroupsWrite, permission.GroupsAssets))
		r.PUT("/{groupId}/assets/{assetId}", h.UpdateAssetOwnership, middleware.RequireAll(permission.GroupsWrite, permission.GroupsAssets))
		r.DELETE("/{groupId}/assets/{assetId}", h.UnassignAsset, middleware.RequireAll(permission.GroupsWrite, permission.GroupsAssets))
	}, tenantMiddlewares...)

	// Access a person inherits from their teams (member profile).
	router.Group("/api/v1/users/{userId}/team-access", func(r Router) {
		r.GET("/", h.ListUserTeamAccess, middleware.RequireAll(permission.GroupsRead, permission.RolesRead))
	}, tenantMiddlewares...)

	// Current user's groups (my groups)
	router.Group("/api/v1/me/groups", func(r Router) {
		r.GET("/", h.ListMyGroups)
	}, tenantMiddlewares...)

	// Current user's accessible assets (my assets)
	router.Group("/api/v1/me/assets", func(r Router) {
		r.GET("/", h.ListMyAssets)
	}, tenantMiddlewares...)
}

// registerScopeRuleRoutes registers scope rule endpoints (nested under groups).
func registerScopeRuleRoutes(
	router Router,
	h *handler.ScopeRuleHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/groups/{groupId}/scope-rules", func(r Router) {
		r.GET("/", h.ListScopeRules, middleware.Require(permission.GroupsRead))
		r.POST("/", h.CreateScopeRule, middleware.Require(permission.GroupsWrite))
		r.POST("/reconcile", h.ReconcileGroup, middleware.Require(permission.GroupsWrite))
		r.GET("/{ruleId}", h.GetScopeRule, middleware.Require(permission.GroupsRead))
		r.PUT("/{ruleId}", h.UpdateScopeRule, middleware.Require(permission.GroupsWrite))
		r.DELETE("/{ruleId}", h.DeleteScopeRule, middleware.Require(permission.GroupsWrite))
		r.POST("/{ruleId}/preview", h.PreviewScopeRule, middleware.Require(permission.GroupsRead))
	}, tenantMiddlewares...)
}

// registerAssignmentRuleRoutes registers assignment rule endpoints.
func registerAssignmentRuleRoutes(
	router Router,
	h *handler.AssignmentRuleHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/assignment-rules", func(r Router) {
		r.GET("/", h.ListRules, middleware.Require(permission.AssignmentRulesRead))
		r.POST("/", h.CreateRule, middleware.Require(permission.AssignmentRulesWrite))
		r.GET("/{id}", h.GetRule, middleware.Require(permission.AssignmentRulesRead))
		r.PUT("/{id}", h.UpdateRule, middleware.Require(permission.AssignmentRulesWrite))
		r.DELETE("/{id}", h.DeleteRule, middleware.RequireOwner(), middleware.Require(permission.AssignmentRulesDelete))
		r.POST("/{id}/test", h.TestRule, middleware.Require(permission.AssignmentRulesRead))
	}, tenantMiddlewares...)
}

// registerPermissionSyncRoutes registers the real-time permission sync endpoint.
// This endpoint supports ETag-based caching for efficient polling.
func registerPermissionSyncRoutes(
	router Router,
	h *handler.PermissionHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Permission sync API with ETag support
	// This endpoint is designed for real-time permission synchronization
	// Frontend polls this endpoint and uses If-None-Match header for efficient caching
	router.Group("/api/v1/me/permissions/sync", func(r Router) {
		r.GET("/", h.GetMyPermissions)
	}, tenantMiddlewares...)
}

// registerRoleRoutes registers role management endpoints.
// Roles define what actions users can perform within a tenant.
// Tenant context is obtained from JWT token.
func registerRoleRoutes(
	router Router,
	h *handler.RoleHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Role CRUD routes. Every write that changes what a role carries or
	// who holds it needs step-up (critical tier), like the other
	// organization-control writes. Taking a role away from a user only
	// narrows access and stays without it.
	router.Group("/api/v1/roles", func(r Router) {
		// List and create roles
		r.GET("/", h.ListRoles, middleware.Require(permission.RolesRead))
		r.POST("/", h.CreateRole, middleware.Require(permission.RolesWrite), requireStepUpSensitive())

		// Custom-role templates (static catalog; creating one is POST /).
		r.GET("/templates", h.ListRoleTemplates, middleware.Require(permission.RolesRead))

		// Single role operations
		r.GET("/{roleId}", h.GetRole, middleware.Require(permission.RolesRead))
		r.PUT("/{roleId}", h.UpdateRole, middleware.Require(permission.RolesWrite), requireStepUpSensitive())
		r.DELETE("/{roleId}", h.DeleteRole, middleware.Require(permission.RolesDelete), requireStepUpSensitive())

		// Apply a template update to a role created from a template (the
		// status is the `template` field of GET /{roleId}).
		r.POST("/{roleId}/template/apply", h.ApplyRoleTemplateUpdate, middleware.Require(permission.RolesWrite), requireStepUpSensitive())

		// Role members
		r.GET("/{roleId}/members", h.ListRoleMembers, middleware.Require(permission.RolesRead))

		// Bulk operations (must be before /{roleId} patterns to avoid conflicts)
		r.POST("/{roleId}/members/bulk", h.BulkAssignRoleMembers, middleware.Require(permission.RolesAssign), requireStepUpSensitive())
	}, tenantMiddlewares...)

	// User role assignments
	router.Group("/api/v1/users/{userId}/roles", func(r Router) {
		// Get user's roles
		r.GET("/", h.GetUserRoles, middleware.Require(permission.RolesRead))

		// Assign role to user
		r.POST("/", h.AssignRole, middleware.Require(permission.RolesAssign), requireStepUpSensitive())

		// Set all roles for user (replace)
		r.PUT("/", h.SetUserRoles, middleware.Require(permission.RolesAssign), requireStepUpSensitive())

		// Remove role from user
		r.DELETE("/{roleId}", h.RemoveRole, middleware.Require(permission.RolesAssign))
	}, tenantMiddlewares...)

	// Permission routes (database-driven permissions list)
	router.Group("/api/v1/permissions", func(r Router) {
		// List all permissions
		r.GET("/", h.ListPermissions, middleware.Require(permission.RolesRead))

		// List modules with permissions (for UI permission picker)
		r.GET("/modules", h.ListModulesWithPermissions, middleware.Require(permission.RolesRead))
	}, tenantMiddlewares...)

	// Current user's roles
	router.Group("/api/v1/me/roles", func(r Router) {
		r.GET("/", h.GetMyRoles)
	}, tenantMiddlewares...)

	// Current user's effective permissions, from their roles (the only source
	// of permissions).
	router.Group("/api/v1/me/permissions", func(r Router) {
		r.GET("/", h.GetMyPermissions)
	}, tenantMiddlewares...)
}

// registerServiceAccountRoutes registers the service account routes:
// organization-owned identities for integrations, managed like members.
func registerServiceAccountRoutes(
	router Router,
	h *handler.ServiceAccountHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/service-accounts", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.MembersRead))
		r.POST("/", h.Create, middleware.Require(permission.ServiceAccountsManage))
		// Deleting a service account ends every key it holds: a recent
		// sign-in, as deleting one of its keys needs.
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ServiceAccountsManage), requireStepUpSensitive())
		// Its API keys: each action needs both the service-account and the API
		// key permission; minting and deleting need a recent sign-in, as they do
		// for your own keys.
		// Listing is for owners and administrators only (owner decision 2026-10-02).
		r.GET("/{id}/api-keys", h.ListKeys, middleware.RequireAdmin(), middleware.RequireAll(permission.MembersRead, permission.APIKeysRead))
		// What a new key would read, for who may mint one.
		r.GET("/{id}/api-keys/reach", h.KeyReach, middleware.RequireAll(permission.ServiceAccountsManage, permission.APIKeysWrite))
		r.POST("/{id}/api-keys", h.CreateKey, middleware.RequireAll(permission.ServiceAccountsManage, permission.APIKeysWrite), requireStepUp(), requireCredentialFactor())
		r.DELETE("/{id}/api-keys/{key_id}", h.DeleteKey, middleware.RequireAll(permission.ServiceAccountsManage, permission.APIKeysDelete), requireStepUpSensitive())
	}, tenantMiddlewares...)
}
