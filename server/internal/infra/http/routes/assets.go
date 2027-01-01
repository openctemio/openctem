package routes

import (
	"net/http"
	"time"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerAssetRoutes registers asset management endpoints.
// Assets are tenant-scoped resources (tenant from JWT token).
// Permission model:
// - Read (GET): assets:read permission
// - Write (POST, PUT): assets:write permission
// - Delete (DELETE): assets:delete permission
//
//nolint:dupl // Route registration functions naturally have similar structure
func registerAssetRoutes(
	router Router,
	h *handler.AssetHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build middleware chain with tenant validation from JWT
	middlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	// The asset page's reads in one response (research/335). Each part is
	// sent through this router with the caller's credentials, so it passes
	// its own endpoint's gates; this route itself needs assets:read.
	assetView := handler.NewAssetViewHandler(router.Handler, nil)

	// Asset routes - tenant from JWT token
	router.Group("/api/v1/assets", func(r Router) {
		// Stats and tags endpoints (must be before /{id} to avoid matching)
		r.GET("/stats", h.GetStats, middleware.Require(permission.AssetsRead), heavyReads.Middleware())
		r.GET("/facets", h.GetFacets, middleware.Require(permission.AssetsRead))
		r.GET("/overview", h.GetInventoryOverview, middleware.Require(permission.AssetsRead))
		r.GET("/tags", h.ListTags, middleware.Require(permission.AssetsRead))
		// Technology filter options, data-scope filtered (RFC-112).
		r.GET("/technologies", h.ListTechnologyFacets, middleware.Require(permission.AssetsRead))
		// The organization's recent asset changes (RFC-069 timeline).
		r.GET("/changes", h.ListTenantChanges, middleware.Require(permission.AssetsRead))

		// Bulk operations (must be before /{id} patterns to avoid route conflicts)
		r.POST("/bulk/sync", h.BulkSync, middleware.Require(permission.AssetsWrite))
		r.POST("/bulk/status", h.BulkUpdateStatus, middleware.Require(permission.AssetsWrite))
		r.POST("/bulk/tags", h.BulkChangeTags, middleware.Require(permission.AssetsWrite))
		// Undoes a delete: who may delete may take it back.
		r.POST("/bulk/reactivate", h.BulkRestore, middleware.Require(permission.AssetsDelete))
		// Archived or retired assets that were seen again stay hidden.
		r.POST("/bulk/keep-hidden", h.KeepHidden, middleware.Require(permission.AssetsWrite))
		// Owners say an asset is theirs or not (assets:read; the service lets
		// only a listed owner or an assets:write holder answer).
		r.POST("/owner-confirmation/bulk", h.AnswerOwnerConfirmationBulk, middleware.Require(permission.AssetsRead))

		// Import operations are registered separately via registerAssetImportRoutes

		// Read operations
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
		r.POST("/search", h.Search, middleware.Require(permission.AssetsRead))
		r.GET("/networks", h.Networks, middleware.Require(permission.AssetsRead))
		// What a rule that chooses assets matches now (stores nothing). People
		// trigger it by typing and it reads up to 20,000 assets.
		r.POST("/selection/preview", h.PreviewSelection, middleware.Require(permission.AssetsRead), heavyReads.Middleware())
		// Needs attention's counts in one read (the same filters as the lists).
		r.GET("/attention/summary", h.AttentionSummary, middleware.Require(permission.AssetsRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.AssetsRead))
		r.POST("/{id}/owner-confirmation", h.AnswerOwnerConfirmation, middleware.Require(permission.AssetsRead))
		r.GET("/{id}/view", assetView.View, middleware.Require(permission.AssetsRead))
		r.GET("/{id}/full", h.GetWithRepository, middleware.Require(permission.AssetsRead))
		r.GET("/{id}/repository", h.GetRepository, middleware.Require(permission.AssetsRead))

		// Write operations
		r.POST("/", h.Create, middleware.Require(permission.AssetsWrite))
		r.POST("/repository", h.CreateRepository, middleware.Require(permission.AssetsWrite))
		r.PUT("/{id}", h.Update, middleware.Require(permission.AssetsWrite))
		r.PUT("/{id}/repository", h.UpdateRepository, middleware.Require(permission.AssetsWrite))
		r.PATCH("/{id}/crown-jewel", h.UpdateCrownJewel, middleware.Require(permission.AssetsWrite))

		// Where the values come from, and a person's locks (RFC-069).
		r.GET("/{id}/attribute-sources", h.GetAttributeSources, middleware.Require(permission.AssetsRead))
		r.PUT("/{id}/attribute-sources/{attribute}/lock", h.LockAttribute, middleware.Require(permission.AssetsWrite))
		r.DELETE("/{id}/attribute-sources/{attribute}/lock", h.ReleaseAttributeLock, middleware.Require(permission.AssetsWrite))
		r.GET("/{id}/changes", h.ListAssetChanges, middleware.Require(permission.AssetsRead))
		// When each attribute class was last observed (RFC-075).
		r.GET("/{id}/freshness", h.GetFreshness, middleware.Require(permission.AssetsRead))
		// What each capability the asset needs has done and why (RFC-093).
		r.GET("/{id}/coverage", h.GetCoverage, middleware.Require(permission.AssetsRead))
		// Open ports of the addresses a domain or subdomain resolves to.
		r.GET("/{id}/resolved-ports", h.GetResolvedPorts, middleware.Require(permission.AssetsRead))
		// The addresses a domain or subdomain resolved to, with history
		// (shared provider addresses are recorded only here).
		r.GET("/{id}/addresses", h.GetNameAddresses, middleware.Require(permission.AssetsRead))
		// How the asset was found: its ancestor chain, each ancestor data-scope
		// checked (docs/architecture/easm.md, Discovery lineage).
		r.GET("/{id}/lineage", h.GetLineage, middleware.Require(permission.AssetsRead))
		// Why the risk score is what it is (docs/architecture/asset-risk-score.md).
		r.GET("/{id}/risk", h.GetRisk, middleware.Require(permission.AssetsRead))
		// Lowering exposure, criticality or the crown-jewel flag: the impact on
		// the open findings, and the requests that wait for a second person
		// (docs/architecture/asset-risk-governance.md). Deciding needs the same
		// permission as approving a finding decision.
		r.POST("/{id}/risk-impact", h.PreviewRiskChange, middleware.Require(permission.AssetsWrite))
		r.GET("/{id}/risk-requests/pending", h.GetPendingRiskRequest, middleware.Require(permission.AssetsRead))
		r.POST("/{id}/risk-requests/{request_id}/approve", h.ApproveRiskRequest, middleware.Require(permission.FindingsApprove))
		r.POST("/{id}/risk-requests/{request_id}/reject", h.RejectRiskRequest, middleware.Require(permission.FindingsApprove))
		r.POST("/{id}/risk-requests/{request_id}/cancel", h.CancelRiskRequest, middleware.Require(permission.AssetsWrite))

		// Status operations
		r.POST("/{id}/activate", h.Activate, middleware.Require(permission.AssetsWrite))
		r.POST("/{id}/deactivate", h.Deactivate, middleware.Require(permission.AssetsWrite))
		r.POST("/{id}/archive", h.Archive, middleware.Require(permission.AssetsWrite))

		// Lifecycle snooze (RFC-004 Phase 0).
		r.POST("/{id}/lifecycle/snooze", h.SnoozeAssetLifecycle, middleware.Require(permission.AssetsWrite))
		r.DELETE("/{id}/lifecycle/snooze", h.UnsnoozeAssetLifecycle, middleware.Require(permission.AssetsWrite))

		// Sync operations (repository assets)
		r.POST("/{id}/sync", h.Sync, middleware.Require(permission.AssetsWrite))

		// Delete operations
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.AssetsDelete))
	}, middlewares...)
}

// registerAssetOwnerRoutes registers asset ownership endpoints.
// Asset owners are nested under assets and tenant-scoped.
// Permission model:
//   - Read (GET): assets:read permission
//   - Write (POST, PUT): assets:write permission
//   - Delete (DELETE): assets:delete permission
//   - A group owner (add/remove) also needs team:groups:write (checked in the
//     handler): it is the group's data-scope assignment.
func registerAssetOwnerRoutes(
	router Router,
	h *handler.AssetOwnerHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	middlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Asset owner routes - nested under assets
	router.Group("/api/v1/assets/{id}/owners", func(r Router) {
		r.GET("/", h.ListOwners, middleware.Require(permission.AssetsRead))
		r.POST("/", h.AddOwner, middleware.Require(permission.AssetsWrite))
		r.PUT("/{ownerId}", h.UpdateOwner, middleware.Require(permission.AssetsWrite))
		r.DELETE("/{ownerId}", h.RemoveOwner, middleware.Require(permission.AssetsDelete))
	}, middlewares...)

	// Explicit per-user data-scope grants. They change who can see the asset,
	// like group assignments and primary / secondary ownership, so they are
	// gated like group data scope (team:groups:*), not like asset edits.
	router.Group("/api/v1/assets/{id}/access-grants", func(r Router) {
		r.GET("/", h.ListAccessGrants, middleware.Require(permission.GroupsRead))
		r.POST("/", h.CreateAccessGrant, middleware.Require(permission.GroupsWrite))
		r.DELETE("/{grant_id}", h.DeleteAccessGrant, middleware.Require(permission.GroupsWrite))
	}, middlewares...)
}

// registerComponentRoutes registers component management endpoints.
// Components are tenant-scoped dependencies/packages (tenant from JWT token).
func registerComponentRoutes(
	router Router,
	h *handler.ComponentHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build middleware chain with tenant validation from JWT.
	// Append the module gate after tenant extraction so it can read the tenant.
	middlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	// SBOM import accepts a 50MB body and parses an arbitrary dependency tree —
	// rate-limit it like the other bulk-import endpoints.
	sbomRL := middleware.NewRateLimiter(&config.RateLimitConfig{
		Enabled:         true,
		RequestsPerSec:  10.0 / 60.0, // 10 requests per minute
		Burst:           3,
		CleanupInterval: 5 * time.Minute,
	}, nil)

	// Software components inventory (RFC-070) - tenant from the token. The
	// inventory is written by producers (sensors, CI, SBOM import); there is
	// no manual create, update or delete.
	router.Group("/api/v1/components", func(r Router) {
		r.GET("/summary", h.Summary, middleware.Require(permission.ComponentsRead))
		r.GET("/sbom", h.ExportSBOM, middleware.Require(permission.ComponentsRead))
		// The route's body limit replaces the global one (10 MiB), which
		// otherwise refused every SBOM above it.
		r.POST("/import", h.ImportSBOM, middleware.Require(permission.ComponentsWrite), sbomRL.Middleware(),
			middleware.BodyLimit(handler.MaxSBOMImportBody))
		r.GET("/", h.List, middleware.Require(permission.ComponentsRead))
		r.GET("/versions/{version_id}", h.GetVersion, middleware.Require(permission.ComponentsRead))
		r.GET("/{id}/versions", h.ListVersions, middleware.Require(permission.ComponentsRead))
		r.GET("/{id}/assets", h.ListAssets, middleware.Require(permission.ComponentsRead))
		r.GET("/{id}/vulnerabilities", h.ListVulnerabilities, middleware.Require(permission.ComponentsRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ComponentsRead))
	}, middlewares...)

	// Asset-scoped component routes
	// One group per sub-path: a group mounted at /api/v1/assets/{id} itself
	// would capture /api/v1/assets/stats, /tags, /{id} and every other
	// one-segment asset route and answer 404.
	router.Group("/api/v1/assets/{id}/components", func(r Router) {
		r.GET("/", h.ListByAsset, middleware.Require(permission.ComponentsRead))
	}, middlewares...)
	router.Group("/api/v1/assets/{id}/dependency-paths", func(r Router) {
		r.GET("/", h.DependencyPaths, middleware.Require(permission.ComponentsRead))
	}, middlewares...)
	router.Group("/api/v1/assets/{id}/dependency-graph", func(r Router) {
		r.GET("/", h.DependencyGraph, middleware.Require(permission.ComponentsRead))
	}, middlewares...)
}

// registerAssetGroupRoutes registers asset group management endpoints.
// Asset groups are tenant-scoped (tenant from JWT token).
func registerAssetGroupRoutes(
	router Router,
	h *handler.AssetGroupHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Asset Group routes - tenant from JWT token
	router.Group("/api/v1/asset-groups", func(r Router) {
		// Stats endpoint (must be before /{id} to avoid matching)
		r.GET("/stats", h.GetStats, middleware.Require(permission.AssetGroupsRead))
		r.GET("/never-scanned", h.GetNeverScanned, middleware.Require(permission.AssetGroupsRead))

		// List and create
		r.GET("/", h.List, middleware.Require(permission.AssetGroupsRead))
		r.POST("/", h.Create, middleware.Require(permission.AssetGroupsWrite))

		// Rule groups: preview a rule, an asset's group history (static
		// paths, before /{id})
		r.POST("/rule/preview", h.PreviewRule, middleware.Require(permission.AssetGroupsWrite))
		r.GET("/assets/{id}/history", h.GetAssetGroupHistory, middleware.Require(permission.AssetGroupsRead))

		// Bulk operations
		r.PATCH("/bulk", h.BulkUpdate, middleware.Require(permission.AssetGroupsWrite))
		r.DELETE("/bulk", h.BulkDelete, middleware.Require(permission.AssetGroupsDelete))

		// Single resource operations
		r.GET("/{id}", h.Get, middleware.Require(permission.AssetGroupsRead))
		r.PUT("/{id}", h.Update, middleware.Require(permission.AssetGroupsWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.AssetGroupsDelete))

		// Figures over all members
		r.GET("/{id}/breakdown", h.GetBreakdown, middleware.Require(permission.AssetGroupsRead))

		// Asset membership
		r.GET("/{id}/assets", h.GetAssets, middleware.Require(permission.AssetGroupsRead))
		r.POST("/{id}/assets", h.AddAssets, middleware.Require(permission.AssetGroupsWrite))
		r.DELETE("/{id}/assets", h.RemoveAssets, middleware.Require(permission.AssetGroupsWrite))
		r.POST("/{id}/assets/paste", h.PasteAssets, middleware.Require(permission.AssetGroupsWrite))
		r.POST("/{id}/assets/matching", h.AddMatching, middleware.Require(permission.AssetGroupsWrite))

		// Rule and membership history
		r.GET("/{id}/rule", h.GetRule, middleware.Require(permission.AssetGroupsRead))
		r.PUT("/{id}/rule", h.SetRule, middleware.Require(permission.AssetGroupsWrite))
		r.GET("/{id}/history", h.GetHistory, middleware.Require(permission.AssetGroupsRead))

		// Findings in group
		r.GET("/{id}/findings", h.GetFindings, middleware.Require(permission.AssetGroupsRead))
	}, tenantMiddlewares...)
}

// scopePeopleOnce reads the data scope of each approver and requester once per
// request.
func scopePeopleOnce(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(scopeapp.WithRequestPeople(r.Context())))
	})
}

// registerScopeRoutes registers scope configuration endpoints.
// Scope configuration includes targets, exclusions, and scan schedules.
func registerScopeRoutes(
	router Router,
	h *handler.ScopeHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build tenant middleware chain from JWT token, gated by the scope_config module.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate, scopePeopleOnce)

	// Scope routes - tenant from JWT token
	router.Group("/api/v1/scope", func(r Router) {
		// Stats endpoint
		r.GET("/stats", h.GetStats, middleware.Require(permission.ScopeRead))

		// Check scope endpoint: a dry run of the scan gate over up to 200
		// targets, limited per member and per organization.
		r.POST("/check", h.CheckScope, append([]Middleware{middleware.Require(permission.ScopeRead)}, scopeCheckLimit()...)...)

		// Whether the last scope change is still being applied: for whoever
		// sees the lists it changes.
		r.GET("/effects", h.GetEffects, middleware.RequireAny(permission.FindingsRead, permission.AssetsRead))

		// Scope settings (RFC-054 §6.3). Changing them widens or narrows the
		// friction on widening: approvers only, with step-up.
		r.GET("/settings", h.GetSettings, middleware.Require(permission.ScopeRead))
		r.PUT("/settings", h.UpdateSettings, middleware.Require(permission.ScopeApprove), requireStepUpSensitive())
		// The owner-only part: how long an intrusive (t2) entry may last
		// (RFC-054 §12.4). Owner, step-up, reason; audited, admins told.
		r.PUT("/settings/intrusive", h.UpdateIntrusiveSettings, middleware.Require(permission.ScopeApprove), middleware.RequireOwner(), requireStepUpSensitive())

		// Scope entries on provider shared addresses (the Scope page card).
		// Moving them out of scope only narrows (scope:write, no step-up;
		// preview first); keeping them scanning lifts the hold, so it asks
		// for a recent re-authentication.
		r.GET("/provider-addresses", h.ListProviderAddresses, middleware.Require(permission.ScopeRead))
		r.POST("/provider-addresses/move", h.MoveProviderAddresses, middleware.Require(permission.ScopeWrite))
		r.POST("/provider-addresses/keep", h.KeepProviderAddresses, middleware.Require(permission.ScopeWrite), requireStepUpSensitive())
	}, tenantMiddlewares...)

	// Scope Target routes
	router.Group("/api/v1/scope/targets", func(r Router) {
		// Read operations
		// ?provider= reads the whole scope: it takes the scope check budget.
		r.GET("/", h.ListTargets, append([]Middleware{middleware.Require(permission.ScopeRead)}, scopeCheckLimitWithQuery("provider")...)...)
		// The providers whose shared addresses the entries name (the list's
		// shared provider filter, ?provider=).
		r.GET("/providers", h.ListTargetProviders, append([]Middleware{middleware.Require(permission.ScopeRead)}, scopeCheckLimit()...)...)
		r.GET("/{id}", h.GetTarget, middleware.Require(permission.ScopeRead))

		// Write operations
		r.POST("/", h.CreateTarget, middleware.Require(permission.ScopeWrite))
		// What a new entry would do (names it would confirm, assets it would
		// bring into scope); writes nothing. It counts like a scope check.
		r.POST("/preview", h.PreviewTarget, append([]Middleware{middleware.Require(permission.ScopeWrite)}, scopeCheckLimit()...)...)
		// Which of the values about to be added no sensor reaches; writes
		// nothing, names no sensor and no zone, and counts like a scope
		// check. Choosing the sensor of an entry changes scan zones: it
		// needs their permission, and the entry must be readable.
		r.POST("/reach", h.AskReach, append([]Middleware{middleware.Require(permission.ScopeWrite)}, scopeCheckLimit()...)...)
		r.POST("/{id}/sensor", h.ChooseTargetSensor, middleware.RequireAll(permission.ScopeRead, permission.ScanZonesWrite))
		r.PUT("/{id}", h.UpdateTarget, middleware.Require(permission.ScopeWrite))
		r.POST("/{id}/activate", h.ActivateTarget, middleware.Require(permission.ScopeWrite))
		r.POST("/{id}/deactivate", h.DeactivateTarget, middleware.Require(permission.ScopeWrite))
		// Replace an entry's pattern: a new entry linked to the old one, with
		// the checks, step-up and approvals of a new entry (in the service).
		// The preview writes nothing.
		r.POST("/{id}/replace", h.ReplaceTarget, middleware.Require(permission.ScopeWrite))
		r.POST("/{id}/replace/preview", h.PreviewReplaceTarget, middleware.Require(permission.ScopeWrite))
		// Approving puts a pending entry (a request or a widening) into
		// effect: approvers only, with step-up (RFC-054 §6.1). Create,
		// update and activate ask for step-up in the service when they widen.
		r.POST("/{id}/approve", h.ApproveTarget, middleware.Require(permission.ScopeApprove), requireStepUpSensitive())
		r.POST("/{id}/reject", h.RejectTarget, middleware.Require(permission.ScopeApprove))
		// An owner approves their own pending entry only when no other
		// approver exists: a fresh authenticator code in the body and a
		// reason (checked in the service), audited at high severity.
		r.POST("/{id}/self-approve", h.SelfApproveTarget, middleware.Require(permission.ScopeApprove))
		// Remind the approvers of a pending entry (once per hour per entry).
		r.POST("/{id}/remind", h.RemindApprovers, middleware.Require(permission.ScopeWrite))
		// Keep a t2 entry intrusive for another attestation period
		// (RFC-054 §12.5): approvers, one click.
		r.POST("/{id}/attest", h.AttestTarget, middleware.Require(permission.ScopeApprove))

		// Bulk operations. Adding many entries asks for step-up in the
		// service (once per batch, as a single add does).
		r.POST("/bulk", h.BulkCreateTargets, middleware.Require(permission.ScopeWrite))
		r.POST("/bulk/delete", h.BulkDeleteTargets, middleware.Require(permission.ScopeDelete))
		// One action on many entries: each entry through its single-change
		// service call (same rules); a widening batch asks step-up once,
		// before any entry changes. Per-entry results, audited with a batch
		// id. The preview counts the visible assets it moves; read-only.
		// Both take the scope check budget (per person and organization).
		r.POST("/bulk/actions", h.BulkTargetAction, append([]Middleware{middleware.Require(permission.ScopeWrite)}, scopeCheckLimit()...)...)
		r.POST("/bulk/preview", h.PreviewBulkTargetAction, append([]Middleware{middleware.Require(permission.ScopeRead)}, scopeCheckLimit()...)...)

		// Delete operations
		r.DELETE("/{id}", h.DeleteTarget, middleware.Require(permission.ScopeDelete))
	}, tenantMiddlewares...)

	// Scope Exclusion routes
	router.Group("/api/v1/scope/exclusions", func(r Router) {
		// Read operations
		r.GET("/", h.ListExclusions, middleware.Require(permission.ScopeRead))
		// How many of the caller's visible assets each exclusion takes out.
		r.GET("/assets", h.CountExclusionAssets, middleware.Require(permission.ScopeRead))
		r.GET("/{id}", h.GetExclusion, middleware.Require(permission.ScopeRead))

		// Write operations
		r.POST("/", h.CreateExclusion, middleware.Require(permission.ScopeWrite))
		r.PUT("/{id}", h.UpdateExclusion, middleware.Require(permission.ScopeWrite))
		// Approval is a separate permission (owner/admin by default). In the
		// Strict scan approval mode a new exclusion is pending and suppresses
		// nothing until approved; in Off and On it is in effect at once
		// (RFC-073 §6) and these routes only clear rows left pending.
		r.POST("/{id}/approve", h.ApproveExclusion, middleware.Require(permission.ScopeExclusionsApprove))
		r.POST("/{id}/reject", h.RejectExclusion, middleware.Require(permission.ScopeExclusionsApprove))
		// How a path exclusion may be tested (RFC-056): the approval
		// permission and a recent sign-in.
		r.PUT("/{id}/testing", h.SetExclusionTesting, middleware.Require(permission.ScopeExclusionsApprove), requireStepUpSensitive())
		r.POST("/{id}/activate", h.ActivateExclusion, middleware.Require(permission.ScopeWrite))
		// Taking an exclusion out of effect widens scope: step-up
		// (RFC-054 §6.2); shortening one asks in the service.
		r.POST("/{id}/deactivate", h.DeactivateExclusion, middleware.Require(permission.ScopeWrite), requireStepUpSensitive())

		// Bulk operations. Adding exclusions only narrows scope (scope:write,
		// no step-up); the preview reads the caller's visible inventory;
		// deleting widens scope (step-up), and is the undo.
		r.POST("/bulk", h.BulkCreateExclusions, middleware.Require(permission.ScopeWrite))
		r.POST("/bulk/preview", h.PreviewBulkExclusions, middleware.Require(permission.ScopeRead))
		r.POST("/bulk/delete", h.BulkDeleteExclusions, middleware.Require(permission.ScopeDelete), requireStepUpSensitive())

		// Delete operations
		r.DELETE("/{id}", h.DeleteExclusion, middleware.Require(permission.ScopeDelete), requireStepUpSensitive())
	}, tenantMiddlewares...)
}

// registerAssetTypeRoutes registers asset type management endpoints.
// Asset types are read-only system configuration created via DB seed.
func registerAssetTypeRoutes(
	router Router,
	h *handler.AssetTypeHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Asset type registry (RFC-042) and the legacy asset_types rows; read-only.
	router.Group("/api/v1/asset-types", func(r Router) {
		r.GET("/", h.ListAssetTypes, middleware.Require(permission.AssetsRead))
		r.GET("/{id}", h.GetAssetType, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
}

// registerFindingSourceRoutes registers finding source configuration endpoints.
// Finding sources are read-only system configuration created via DB seed.
// These are used for categorizing vulnerability/finding sources (SAST, DAST, pentest, etc.)
func registerFindingSourceRoutes(
	router Router,
	h *handler.FindingSourceHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Finding source catalog (read-only): the list, with each source's
	// category, is the one read.
	router.Group("/api/v1/finding-sources", func(r Router) {
		r.GET("/", h.ListFindingSources, middleware.Require(permission.FindingsRead))
	}, tenantMiddlewares...)
}

// registerAttackSurfaceRoutes registers attack surface endpoints.
// Attack surface provides aggregated statistics for external attack surface monitoring.
// Tenant stats use tenant from JWT token.
func registerAttackSurfaceRoutes(
	router Router,
	h *handler.AttackSurfaceHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build tenant middleware chain from JWT token.
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate, includeDiscoveredAssets)

	// Attack Surface routes. The surface statistics are inventory
	// (assets:read); the computed attack routes (scores, routes to one
	// asset, exposure chains) need attack_surface:paths:read.
	router.Group("/api/v1/attack-surface", func(r Router) {
		r.GET("/stats", h.GetStats, middleware.Require(permission.AssetsRead), heavyReads.Middleware())
		// Attack path scoring — BFS reachability analysis from public entry points.
		// Returns top assets ranked by composite path score (reachability × risk × criticality).
		r.GET("/attack-paths", h.GetAttackPaths, middleware.Require(permission.AttackPathsRead), heavyReads.Middleware())
		// Attack paths to one asset: routes, step weights, choke points (404
		// outside the caller's data scope).
		r.GET("/attack-paths/{id}", h.GetAttackPathsToAsset, middleware.Require(permission.AttackPathsRead), heavyReads.Middleware())
		// Exposure chains — concrete shortest paths from public entry points to
		// assets carrying KEV/critical findings, ranked by urgency.
		r.GET("/exposure-chains", h.GetExposureChains, middleware.Require(permission.AttackPathsRead), heavyReads.Middleware())
	}, tenantMiddlewares...)
}

// registerEASMRoutes registers the EASM endpoints (RFC-036), behind the
// attack_surface module like the rest of the external surface (O10).
func registerEASMRoutes(
	router Router,
	h *handler.EASMHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// include_discovered=true counts discovered assets in the summary and
	// the change feed (research/124).
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate, includeDiscoveredAssets)
	router.Group("/api/v1/easm", func(r Router) {
		r.GET("/summary", h.Summary, middleware.Require(permission.AssetsRead))
		if h.HasChanges() {
			r.GET("/changes", h.Changes, middleware.Require(permission.AssetsRead))
		}
		if h.HasReview() {
			r.GET("/candidates", h.Candidates, middleware.Require(permission.AssetsRead))
			r.POST("/candidates/decisions", h.Decide, middleware.Require(permission.AssetsWrite))
		}
		// Review by rule (RFC-054 §6.7): a rule is a scope entry or an
		// exclusion, created through the scope service (its own step-up and
		// approvals); scope:write is checked in the handler for those.
		// Suggestion cards: read only; accepting one is POST
		// /scope/targets/bulk with its own gates.
		if h.HasSuggestions() {
			r.GET("/suggestions", h.SuggestionCards, middleware.Require(permission.AssetsRead))
		}
		// Bulk decisions on the addresses card (research/425): each item is
		// checked against the caller's own card. Adding is a scope write
		// (step-up and approvals in the scope service); "not ours" is an
		// attribution decision; "this network is ours" declares a network
		// seed, with step-up.
		if h.HasAddressDecisions() {
			r.POST("/suggestions/addresses/add", h.AddAddresses, middleware.Require(permission.ScopeWrite))
			r.POST("/suggestions/addresses/reject", h.RejectAddresses, middleware.Require(permission.AssetsWrite))
			r.POST("/suggestions/addresses/lookup", h.RetryAddressLookup, middleware.Require(permission.AssetsWrite))
			r.POST("/suggestions/networks/ours", h.NetworkIsOurs, middleware.Require(permission.ScopeWrite), requireStepUpSensitive())
			r.POST("/suggestions/networks/not-ours", h.NetworkNotOurs, middleware.Require(permission.AssetsWrite))
			r.DELETE("/suggestions/declined-networks/{id}", h.UndeclineNetwork, middleware.Require(permission.AssetsWrite))
		}
		if h.HasRules() {
			r.GET("/candidates/suggestions", h.Suggestions, middleware.Require(permission.AssetsRead))
			r.POST("/candidates/rules/preview", h.PreviewRule, middleware.Require(permission.AssetsRead))
			r.POST("/candidates/rules", h.ApplyRule, middleware.Require(permission.AssetsWrite))
		}
	}, tenantMiddlewares...)
}

// registerEASMVerifiedDomainRoutes registers tenant self-service domain
// verification for EASM (research/22 P0-10, decision E6): scope
// permissions like the seeds, behind the attack_surface module. These rows
// never admit SSO users; SSO domains stay in the admin console.
func registerEASMVerifiedDomainRoutes(
	router Router,
	h *handler.EASMVerifiedDomainHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/easm/verified-domains", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ScopeRead))
		r.POST("/", h.Create, middleware.Require(permission.ScopeWrite))
		r.POST("/{id}/verify", h.Verify, middleware.Require(permission.ScopeWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ScopeDelete))
	}, tenantMiddlewares...)
}

// registerEASMSettingsRoutes registers the tenant's attack-surface monitoring
// settings and run-now (research/22 P0-11), behind the attack_surface module.
func registerEASMSettingsRoutes(
	router Router,
	h *handler.EASMSettingsHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	// Own sub-paths: registerEASMRoutes already mounts /api/v1/easm, and chi
	// panics when the same path is mounted twice.
	router.Group("/api/v1/easm/settings", func(r Router) {
		// Reading shows the monitoring policy and its run times: those who may run
		// a sweep (scope:write) and administrators, not every viewer.
		r.GET("/", h.Get, middleware.Require(permission.ScopeWrite))
		r.PUT("/", h.Update, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin())
	}, tenantMiddlewares...)
	router.Group("/api/v1/easm/sweeps", func(r Router) {
		r.POST("/", h.RunNow, middleware.Require(permission.ScopeWrite))
	}, tenantMiddlewares...)
}

// registerEASMDiscoveryRoutes registers discovery management: the
// organization's coverage work by stage (read: scans:read), Run per stage
// and Run all (the scan trigger's scans:write + scans:execute) and Abort all
// (the run cancel's scans:write), behind the attack_surface module. The
// handler also requires an unrestricted data scope.
func registerEASMDiscoveryRoutes(
	router Router,
	h *handler.EASMDiscoveryHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/attack-surface/discovery", func(r Router) {
		r.GET("/", h.Overview, middleware.Require(permission.ScansRead))
		r.GET("/export", h.Export, middleware.Require(permission.ScansRead))
		run := append([]Middleware{middleware.RequireAll(permission.ScansWrite, permission.ScansExecute)}, scanTriggerLimit()...)
		r.POST("/stages/{stage}/run", h.RunStage, run...)
		r.POST("/run", h.RunAll, run...)
		r.POST("/cancel", h.AbortAll, middleware.Require(permission.ScansWrite))
	}, tenantMiddlewares...)
}

// registerBranchRoutes registers branch management endpoints.
// Branches are repository-scoped, tenant from JWT token.
func registerBranchRoutes(
	router Router,
	h *handler.BranchHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build tenant middleware chain from JWT token.
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	// Branch routes - tenant from JWT token, scoped to repository
	router.Group("/api/v1/repositories/{repositoryId}/branches", func(r Router) {
		// Compare branches (must be before /{branchId} to avoid matching)
		r.GET("/compare", h.Compare, middleware.Require(permission.AssetsRead))

		// List branches for a repository
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))

		// Create a new branch
		r.POST("/", h.Create, middleware.Require(permission.AssetsWrite))

		// Get, update, delete specific branch
		r.GET("/{branchId}", h.Get, middleware.Require(permission.AssetsRead))
		r.PUT("/{branchId}", h.Update, middleware.Require(permission.AssetsWrite))
		r.DELETE("/{branchId}", h.Delete, middleware.Require(permission.AssetsDelete))

		// Default branch management
		r.GET("/default", h.GetDefault, middleware.Require(permission.AssetsRead))
		r.PUT("/{branchId}/default", h.SetDefault, middleware.Require(permission.AssetsWrite))
	}, tenantMiddlewares...)
}

// registerCertificateRoutes registers the Certificates view of the external
// attack surface: certificate assets, scoped by their own data scope.
func registerCertificateRoutes(router Router, h *handler.CertificateHandler, authMiddleware Middleware, userSyncMiddleware Middleware, moduleGate Middleware) {
	// The module gate runs after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/attack-surface/certificates", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
		r.GET("/stats", h.Stats, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
}

// registerTechnologyRoutes registers the Technologies view of the external
// attack surface: technologies grouped by version, scoped per asset.
func registerTechnologyRoutes(router Router, h *handler.TechnologyHandler, authMiddleware Middleware, userSyncMiddleware Middleware, moduleGate Middleware) {
	// The module gate runs after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/attack-surface/technologies", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
		r.GET("/stats", h.Stats, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
}

// registerEASMPostureRoutes registers the attack surface posture score: the
// read is scoped per asset; Recalculate now is an action on the
// organization's facts; the schedule is an organization setting.
func registerEASMPostureRoutes(router Router, h *handler.EASMPostureHandler, authMiddleware Middleware, userSyncMiddleware Middleware, moduleGate Middleware) {
	// The module gate runs after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/attack-surface/posture", func(r Router) {
		r.GET("/", h.Get, middleware.Require(permission.AssetsRead))
		r.POST("/refresh", h.Recalculate, middleware.Require(permission.AssetsWrite))
		r.PUT("/schedule", h.SetSchedule, middleware.Require(permission.SettingsWrite))
	}, tenantMiddlewares...)
}

// registerWebEndpointRoutes registers the web surface sub-inventory
// (RFC-056): endpoints under their origin asset, scoped by the origin's data
// scope.
func registerWebEndpointRoutes(router Router, h *handler.WebEndpointHandler, authMiddleware Middleware, userSyncMiddleware Middleware) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/web-endpoints", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
		r.GET("/stats", h.Stats, middleware.Require(permission.AssetsRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.AssetsRead))
		r.GET("/{id}/parameters", h.Parameters, middleware.Require(permission.AssetsRead))
		r.PATCH("/{id}", h.Update, middleware.Require(permission.AssetsWrite))
	}, tenantMiddlewares...)
	router.Group("/api/v1/assets/{id}/web-endpoints", func(r Router) {
		r.GET("/", h.ListByAsset, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
	// One level of the origin's path tree; the service asserts the asset's
	// tenant and the caller's data scope (404 otherwise).
	router.Group("/api/v1/assets/{id}/web-paths", func(r Router) {
		r.GET("/", h.Paths, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
	router.Group("/api/v1/web-path-patterns", func(r Router) {
		r.GET("/", h.Patterns, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
	router.Group("/api/v1/web-origins", func(r Router) {
		r.GET("/", h.Origins, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
	router.Group("/api/v1/web-endpoint-events", func(r Router) {
		r.GET("/", h.Events, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
	router.Group("/api/v1/web-path-catalog", func(r Router) {
		r.GET("/", h.Catalog, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
}

// registerAPISpecRoutes registers the API descriptions of web origins and
// their drift (RFC-056).
func registerAPISpecRoutes(router Router, h *handler.APISpecHandler, authMiddleware Middleware, userSyncMiddleware Middleware) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/assets/{id}/api-specs", func(r Router) {
		r.GET("/", h.ListByAsset, middleware.Require(permission.AssetsRead))
		r.POST("/", h.Upload, middleware.Require(permission.AssetsWrite))
	}, tenantMiddlewares...)
	router.Group("/api/v1/api-specs", func(r Router) {
		r.GET("/{id}", h.Get, middleware.Require(permission.AssetsRead))
		r.GET("/{id}/drift", h.Drift, middleware.Require(permission.AssetsRead))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.AssetsWrite))
	}, tenantMiddlewares...)
}

// registerAssetServiceRoutes registers asset service endpoints.
// Services are network services discovered on assets (ports, protocols).
// Part of the CTEM Discovery phase.
func registerAssetServiceRoutes(
	router Router,
	h *handler.AssetServiceHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Services are read and added through their asset only (the asset's
	// data scope applies); there is no tenant-wide /services collection.
	router.Group("/api/v1/assets/{id}/services", func(r Router) {
		r.GET("/", h.ListByAsset, middleware.Require(permission.AssetsRead))
		r.POST("/", h.Create, middleware.Require(permission.AssetsWrite))
	}, tenantMiddlewares...)
}

// registerAssetRelationshipRoutes registers asset relationship endpoints.
// Relationships are directed graph edges between assets (CMDB patterns).
// Part of the CTEM Discovery phase for mapping attack surface topology.
func registerAssetRelationshipRoutes(
	router Router,
	h *handler.AssetRelationshipHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build tenant middleware chain from JWT token, gated by the relationships module.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	// Asset-scoped relationship routes
	router.Group("/api/v1/assets/{id}/relationships", func(r Router) {
		r.GET("/", h.ListByAsset, middleware.Require(permission.AssetsRead))
		// Grouped by type and direction, with the related asset's state;
		// related assets outside the caller's data scope are only counted.
		r.GET("/groups", h.RelatedGroups, middleware.Require(permission.AssetsRead))
		r.POST("/", h.Create, middleware.Require(permission.AssetsWrite))
		// Bulk create — fan-out from one source asset to many targets
		// in a single round trip. Source asset validation runs ONCE
		// for the whole batch instead of per-item.
		r.POST("/batch", h.BatchCreate, middleware.Require(permission.AssetsWrite))
	}, tenantMiddlewares...)

	// The neighborhood walks up to three hops and several hundred assets
	// per call: a per-user rate limit on top of its node cap and statement
	// timeout (docs/architecture/asset-relationships.md, "Neighborhood").
	neighborhoodRL := middleware.NewRateLimiter(&config.RateLimitConfig{
		Enabled: true, RequestsPerSec: 2, Burst: 30, CleanupInterval: 5 * time.Minute,
	}, nil)
	router.Group("/api/v1/assets/{id}/neighborhood", func(r Router) {
		r.GET("/", h.Neighborhood, middleware.Require(permission.AssetsRead), neighborhoodRL.UserMiddleware())
	}, tenantMiddlewares...)

	// Standalone relationship routes (direct CRUD by relationship ID).
	router.Group("/api/v1/relationships", func(r Router) {
		r.GET("/{relationshipId}", h.Get, middleware.Require(permission.AssetsRead))
		r.PUT("/{relationshipId}", h.Update, middleware.Require(permission.AssetsWrite))
		r.DELETE("/{relationshipId}", h.Delete, middleware.Require(permission.AssetsDelete))
	}, tenantMiddlewares...)
}

// registerRelationshipSuggestionRoutes registers relationship suggestion endpoints.
// Suggestions are auto-generated relationship recommendations based on asset analysis.
func registerRelationshipSuggestionRoutes(
	router Router,
	h *handler.RelationshipSuggestionHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Suggestions are relationships the platform proposes: they follow the
	// relationships module, as the console page and the relationship API do.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	// Suggestion routes under /api/v1/relationships/suggestions
	router.Group("/api/v1/relationships/suggestions", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
		r.GET("/count", h.CountPending, middleware.Require(permission.AssetsRead))
		r.POST("/generate", h.Generate, middleware.Require(permission.AssetsWrite))
		r.POST("/approve-all", h.ApproveAll, middleware.Require(permission.AssetsWrite))
		r.POST("/approve-batch", h.ApproveBatch, middleware.Require(permission.AssetsWrite))
		r.POST("/{id}/approve", h.Approve, middleware.Require(permission.AssetsWrite))
		r.POST("/{id}/dismiss", h.Dismiss, middleware.Require(permission.AssetsWrite))
		r.PATCH("/{id}/type", h.UpdateType, middleware.Require(permission.AssetsWrite))
	}, tenantMiddlewares...)
}

// registerAssetStateHistoryRoutes registers asset state history endpoints.
// State history tracks changes for audit, compliance, and shadow IT detection.
// Part of the CTEM Discovery phase.
func registerAssetStateHistoryRoutes(
	router Router,
	h *handler.AssetStateHistoryHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// The "What changed" views. The generic list, get, stats, timeline and
	// compliance reads were removed: these views and the asset-scoped
	// history cover them.
	router.Group("/api/v1/state-history", func(r Router) {
		// The totals of every change view in one response (the What changed strip).
		r.GET("/counts", h.Counts, middleware.Require(permission.AssetsRead))

		// Shadow IT detection
		r.GET("/shadow-it", h.ShadowITCandidates, middleware.Require(permission.AssetsRead))
		r.GET("/appearances", h.RecentAppearances, middleware.Require(permission.AssetsRead))
		r.GET("/disappearances", h.RecentDisappearances, middleware.Require(permission.AssetsRead))

		// Exposure tracking
		r.GET("/exposure-changes", h.ExposureChanges, middleware.Require(permission.AssetsRead))
		r.GET("/newly-exposed", h.NewlyExposed, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)

	// Asset-scoped state history routes
	router.Group("/api/v1/assets/{id}/state-history", func(r Router) {
		r.GET("/", h.ListByAsset, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
}

// registerAssetIdentifierRoutes registers the asset identifiers endpoint
// (asset identity model).
func registerAssetIdentifierRoutes(
	router Router,
	h *handler.AssetIdentifierHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/assets/{id}/identifiers", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
}

// registerAssetAttributionRoutes registers the asset attribution endpoint
// (RFC-036 §6.4).
func registerAssetAttributionRoutes(
	router Router,
	h *handler.AssetAttributionHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/assets/{id}/attribution", func(r Router) {
		r.GET("/", h.Get, middleware.Require(permission.AssetsRead))
		r.PUT("/", h.Decide, middleware.Require(permission.AssetsWrite))
	}, tenantMiddlewares...)
}

// registerAssetImportRoutes registers bulk asset import endpoints.
func registerAssetImportRoutes(
	router Router,
	h *handler.AssetImportHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Bulk import accepts large bodies (50–100MB) and creates up to 100k assets
	// per call, so rate-limit it (per the security checklist): ~10 imports/min
	// per client, small burst.
	importRL := middleware.NewRateLimiter(&config.RateLimitConfig{
		Enabled:         true,
		RequestsPerSec:  10.0 / 60.0, // 10 requests per minute
		Burst:           3,
		CleanupInterval: 5 * time.Minute,
	}, nil)

	router.Group("/api/v1/assets/import", func(r Router) {
		// The route's body limit replaces the global one (10 MiB).
		r.POST("/csv", h.ImportCSV, middleware.RequireAll(permission.AssetsWrite, permission.AssetsImport), importRL.Middleware(),
			middleware.BodyLimit(handler.MaxAssetCSVImportBody))
	}, tenantMiddlewares...)
}

// registerAssetSoftwareRoutes registers the asset's software list (RFC-066).
func registerAssetSoftwareRoutes(router Router, h *handler.AssetSoftwareHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/assets/{id}/software", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerAssetTechnologyRoutes registers the technologies detected on an
// asset (RFC-112).
func registerAssetTechnologyRoutes(router Router, h *handler.AssetTechnologyHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	router.Group("/api/v1/assets/{id}/technologies", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerEASMLookalikeRoutes registers passive lookalike-domain monitoring
// (RFC-083): scope permissions, behind the attack_surface module.
func registerEASMLookalikeRoutes(
	router Router,
	h *handler.EASMLookalikeHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/easm/lookalikes", func(r Router) {
		r.GET("/watches", h.List, middleware.Require(permission.ScopeRead))
		r.POST("/watches", h.Create, middleware.Require(permission.ScopeWrite))
		r.PUT("/watches/{id}", h.Update, middleware.Require(permission.ScopeWrite))
		r.DELETE("/watches/{id}", h.Delete, middleware.Require(permission.ScopeDelete))
		r.GET("/watches/{id}/registered", h.Registered, middleware.Require(permission.ScopeRead))
	}, tenantMiddlewares...)
}

// registerPageMonitorRoutes registers web page monitoring (RFC-138): reads
// take assets:read plus the data scope of the watch's web service (checked in
// the service, 404); watch changes schedule active fetches and take
// scans:write. Behind the attack_surface module.
func registerPageMonitorRoutes(
	router Router,
	h *handler.PageMonitorHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/easm/page-monitoring", func(r Router) {
		r.GET("/watches", h.ListWatches, middleware.Require(permission.AssetsRead))
		r.POST("/watches", h.CreateWatch, middleware.Require(permission.ScansWrite))
		r.PUT("/watches/{id}", h.UpdateWatch, middleware.Require(permission.ScansWrite))
		r.DELETE("/watches/{id}", h.DeleteWatch, middleware.Require(permission.ScansWrite))
		r.GET("/suggestions", h.Suggestions, middleware.Require(permission.AssetsRead))
		r.GET("/changes", h.ListChanges, middleware.Require(permission.AssetsRead))
		r.GET("/changes/{id}", h.GetChange, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
}

// registerEASMNetworkSeedRoutes registers network seeds (RFC-082): scope
// permissions like the verified domains, behind the attack_surface module.
// A seed never authorizes a probe; suggested prefixes are added through
// POST /api/v1/scope/targets with its own approvals and step-up.
func registerEASMNetworkSeedRoutes(
	router Router,
	h *handler.EASMNetworkSeedHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/easm/network-seeds", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ScopeRead))
		r.POST("/", h.Create, middleware.Require(permission.ScopeWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ScopeDelete))
		r.POST("/{id}/expand", h.Expand, middleware.Require(permission.ScopeWrite))
	}, tenantMiddlewares...)
}

// registerAssetWebEvidenceRoutes registers an asset's web evidence (RFC-081):
// assets:read plus the asset's data scope (checked in the handler, 404),
// behind the attack_surface module.
func registerAssetWebEvidenceRoutes(
	router Router,
	h *handler.AssetWebEvidenceHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/assets/{id}/web-evidence", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.AssetsRead))
		r.GET("/{evidence_id}/screenshot", h.Screenshot, middleware.Require(permission.AssetsRead))
	}, tenantMiddlewares...)
}
