package routes

import (
	"net/http"
	"slices"
	"time"

	exposuresvc "github.com/openctemio/openctem/server/internal/app/exposure"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// commentReactionsPerMinute caps reaction add/remove requests per user.
const commentReactionsPerMinute = 60

// leakedAccountRights tells the exposure register what the caller may do with
// leaked accounts. It runs after the caller's permissions are known.
func leakedAccountRights(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		next.ServeHTTP(w, r.WithContext(exposuresvc.WithLeakedAccounts(ctx, exposuresvc.LeakedAccounts{
			Read:  middleware.HasPermission(ctx, permission.CredentialsRead.String()),
			Write: middleware.HasPermission(ctx, permission.CredentialsWrite.String()),
		})))
	})
}

// registerExposureRoutes registers exposure event management endpoints.
// Exposures are tenant-scoped attack surface changes.
func registerExposureRoutes(
	router Router,
	h *handler.ExposureHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build tenant middleware chain from JWT token.
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate, leakedAccountRights)

	// Exposure routes - tenant from JWT token
	router.Group("/api/v1/exposures", func(r Router) {
		// Stats endpoint (must be before /{id} to avoid matching)
		r.GET("/stats", h.GetStats, middleware.RequireAll(permission.FindingsRead, permission.ExposuresRead))

		// Bulk ingest (must be before /{id} to avoid matching)
		r.POST("/ingest", h.BulkIngest, middleware.RequireAll(permission.FindingsWrite, permission.ExposuresWrite))

		// Read operations
		r.GET("/", h.List, middleware.RequireAll(permission.FindingsRead, permission.ExposuresRead))
		r.GET("/{id}", h.Get, middleware.RequireAll(permission.FindingsRead, permission.ExposuresRead))

		// Write operations
		r.POST("/", h.Create, middleware.RequireAll(permission.FindingsWrite, permission.ExposuresWrite))

		// State transitions
		r.POST("/{id}/resolve", h.Resolve, middleware.RequireAll(permission.FindingsWrite, permission.ExposuresTriage))
		// Accepting the risk of, or dismissing, an exposure is the same
		// disposition a finding can only reach through the approval workflow
		// (FindingStatus.RequiresApproval: accepted / false_positive), so it
		// needs the approver permission, not findings:write. Exposures have no
		// request/approve records of their own; the approver sets the state
		// directly, with the reason recorded in the state history.
		//
		// A high or critical exposure takes two approvers: the first call
		// stores a pending request (202), a different approver's call for the
		// same disposition applies it; reject drops the request.
		r.POST("/{id}/accept", h.Accept, middleware.RequireAll(permission.FindingsApprove, permission.ExposuresTriage))
		r.POST("/{id}/false-positive", h.MarkFalsePositive, middleware.RequireAll(permission.FindingsApprove, permission.ExposuresTriage))
		r.POST("/{id}/disposition/reject", h.RejectDisposition, middleware.RequireAll(permission.FindingsApprove, permission.ExposuresTriage))
		r.POST("/{id}/reactivate", h.Reactivate, middleware.RequireAll(permission.FindingsWrite, permission.ExposuresTriage))
		r.POST("/{id}/start-progress", h.StartProgress, middleware.RequireAll(permission.FindingsWrite, permission.ExposuresTriage))
		// Analyst severity override: the same precise permission a finding's
		// severity change needs, plus exposure triage. Reason required,
		// audited; the four-eyes rule keeps reading the reported peak.
		r.PATCH("/{id}/severity", h.ChangeSeverity, middleware.RequireAll(permission.FindingsSeverity, permission.ExposuresTriage))

		// History
		r.GET("/{id}/history", h.GetHistory, middleware.RequireAll(permission.FindingsRead, permission.ExposuresRead))

		// Delete operations
		r.DELETE("/{id}", h.Delete, middleware.RequireAll(permission.FindingsDelete, permission.ExposuresDelete))
	}, tenantMiddlewares...)
}

// registerExposureItemRoutes registers the Exposure Items view of the
// external attack surface: exposures with their assets, scoped by the asset's
// data scope. Writes stay the typed /exposures commands.
func registerExposureItemRoutes(router Router, h *handler.ExposureHandler, authMiddleware Middleware, userSyncMiddleware Middleware, moduleGate Middleware) {
	// The module gate runs after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate, leakedAccountRights)
	router.Group("/api/v1/attack-surface/exposures", func(r Router) {
		r.GET("/", h.ListItems, middleware.RequireAll(permission.FindingsRead, permission.ExposuresRead))
		r.GET("/stats", h.ItemStats, middleware.RequireAll(permission.FindingsRead, permission.ExposuresRead))
		r.GET("/assets", h.ItemsByAsset, middleware.RequireAll(permission.FindingsRead, permission.ExposuresRead))
	}, tenantMiddlewares...)
}

// registerThreatIntelRoutes registers threat intelligence endpoints.
// Threat intel serves the platform's EPSS scores and KEV catalog, and the
// organization's exposure counts against them (/stats).
// Permission model:
// - Read (GET, POST /enrich): vulnerabilities:read
// - Write: none here; the feed syncs are platform-wide (/api/v1/admin).
//
// Every route but /freshness runs on the standard organization chain:
// an active membership, live permissions and the Threat Intel module gate,
// so a removed or suspended member, or one whose role lost the permission,
// is refused at once instead of when the access token expires. /freshness
// carries no organization data and stays readable by any signed-in user
// (the "data as of" banner, also shown before an organization is chosen).
func registerThreatIntelRoutes(
	router Router,
	h *handler.ThreatIntelHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	if moduleGate != nil {
		// The module gate runs after tenant extraction so it can read the tenant.
		tenantMiddlewares = append(tenantMiddlewares, moduleGate)
	}

	router.Group("/api/v1/threat-intel", func(r Router) {
		// Unified stats endpoint (combines EPSS, KEV, and sync status)
		r.GET("/stats", h.GetThreatIntelStats, middleware.Require(permission.VulnerabilitiesRead), heavyReads.Middleware())

		// Sync status (read only). The feed syncs are platform-wide: an
		// organization may neither run nor toggle them, so there is no write
		// route here. Operators use /api/v1/admin/threat-intel.
		r.GET("/sync", h.GetSyncStatusesTenant, middleware.Require(permission.VulnerabilitiesRead))
		r.GET("/sync/{source}", h.GetSyncStatusTenant, middleware.Require(permission.VulnerabilitiesRead))

		// CVE enrichment (combine EPSS + KEV data)
		r.GET("/enrich/{cveId}", h.EnrichCVE, middleware.Require(permission.VulnerabilitiesRead))
		r.POST("/enrich", h.EnrichCVEs, middleware.Require(permission.VulnerabilitiesRead))

		// EPSS scores (must have stats before {cveId} to avoid route conflicts)
		r.GET("/epss/stats", h.GetEPSSStats, middleware.Require(permission.VulnerabilitiesRead))
		r.GET("/epss/{cveId}", h.GetEPSSScore, middleware.Require(permission.VulnerabilitiesRead))

		// KEV catalog (must have stats before {cveId} to avoid route conflicts)
		r.GET("/kev/stats", h.GetKEVStats, middleware.Require(permission.VulnerabilitiesRead))
		r.GET("/kev/{cveId}", h.GetKEVEntry, middleware.Require(permission.VulnerabilitiesRead))
	}, tenantMiddlewares...)

	// Freshness of the platform's vulnerability data: any signed-in user
	// (the banner and "data as of"); no organization data.
	router.GET("/api/v1/threat-intel/freshness", h.GetFreshness, buildBaseMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerCredentialRoutes registers credential leak management endpoints.
// Credentials are tenant-scoped (tenant from JWT token).
func registerCredentialRoutes(
	router Router,
	h *handler.CredentialImportHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build tenant middleware chain from JWT token, then the module gate.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	// Credential routes - tenant from JWT token (admin interface)
	router.Group("/api/v1/credentials", func(r Router) {
		// List credentials (must be before /{id} to avoid conflicts)
		r.GET("/", h.List, middleware.Require(permission.CredentialsRead))

		// Stats endpoint (must be before other routes to avoid conflicts)
		r.GET("/stats", h.GetStats, middleware.Require(permission.CredentialsRead))

		// Enum values (for UI dropdowns)
		r.GET("/enums", h.GetEnums, middleware.Require(permission.CredentialsRead))

		// Identity-centric view (credentials grouped by username/email)
		r.GET("/identities", h.ListByIdentity, middleware.Require(permission.CredentialsRead))

		// Get exposures for a specific identity (lazy load)
		r.GET("/identities/{identity}/exposures", h.GetExposuresForIdentity, middleware.Require(permission.CredentialsRead))

		// Import endpoints
		r.POST("/import", h.Import, middleware.Require(permission.CredentialsWrite))
		r.POST("/import/csv", h.ImportCSV, middleware.Require(permission.CredentialsWrite))
		r.GET("/import/template", h.GetTemplate, middleware.Require(permission.CredentialsRead))

		// Get single credential by ID
		r.GET("/{id}", h.GetByID, middleware.Require(permission.CredentialsRead))

		// Reveal the plaintext secret. Read returns only a mask and a
		// fingerprint; this needs its own permission and a recent sign-in
		// (step-up), and is audited.
		r.POST("/{id}/reveal", h.RevealSecret, middleware.Require(permission.CredentialsReveal), requireStepUp())

		// Get related credentials (same identity)
		r.GET("/{id}/related", h.GetRelatedCredentials, middleware.Require(permission.CredentialsRead))

		// State change endpoints
		r.POST("/{id}/resolve", h.Resolve, middleware.Require(permission.CredentialsWrite))
		// Accept and false-positive set the same exposure dispositions that
		// /exposures/{id}/accept and /false-positive gate on the approver
		// permission, so they need findings:approve as well as credentials:write.
		// A high or critical leak takes two approvers, as for exposures.
		r.POST("/{id}/accept", h.Accept, middleware.RequireAll(permission.CredentialsWrite, permission.FindingsApprove))
		r.POST("/{id}/false-positive", h.MarkFalsePositive, middleware.RequireAll(permission.CredentialsWrite, permission.FindingsApprove))
		r.POST("/{id}/disposition/reject", h.RejectDisposition, middleware.RequireAll(permission.CredentialsWrite, permission.FindingsApprove))
		r.POST("/{id}/reactivate", h.Reactivate, middleware.Require(permission.CredentialsWrite))
	}, tenantMiddlewares...)

}

// registerVulnerabilityRoutes registers vulnerability and finding management endpoints.
// Vulnerabilities are global (CVE database), Findings are tenant-scoped (tenant from JWT token).
func registerVulnerabilityRoutes(
	router Router,
	h *handler.VulnerabilityHandler,
	findingActionsHandler *handler.FindingActionsHandler,
	jiraHandler *handler.JiraWebhookHandler,
	remediationGroupHandler *handler.RemediationGroupHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build base middleware chain
	baseMiddlewares := buildBaseMiddlewares(authMiddleware, userSyncMiddleware)
	// The finding page's reads in one response (research/335). Each part is
	// sent through this router with the caller's credentials, so it passes
	// its own endpoint's gates; this route itself needs findings:read.
	findingView := handler.NewFindingViewHandler(router.Handler, nil)

	// Vulnerability routes - global CVE database (no tenant required for catalog ops).
	// EXCEPTION: /{id}/affected-assets and /cve/{cveId}/affected-assets are
	// blast-radius reverse lookups that JOIN findings × assets — those need
	// tenant context. We apply middleware.RequireTenant() per-route below
	// (chi doesn't allow two Group() blocks on the same mount path).
	router.Group("/api/v1/vulnerabilities", func(r Router) {
		// Read operations
		r.GET("/", h.ListVulnerabilities, middleware.Require(permission.VulnerabilitiesRead))
		r.GET("/{id}", h.GetVulnerability, middleware.Require(permission.VulnerabilitiesRead))
		r.GET("/cve/{cveId}", h.GetVulnerabilityByCVE, middleware.Require(permission.VulnerabilitiesRead))

		// Blast-radius reverse lookups (tenant-scoped). Use
		// tenantOverlayMiddlewares() to apply RequireTenant + active-membership
		// + CSRF + rate-limit per-route, since chi forbids mounting a second
		// Group on the same path. See routes.go.
		tenantScopedMW := append(tenantOverlayMiddlewares(),
			middleware.Require(permission.VulnerabilitiesRead))
		r.GET("/{id}/affected-assets", h.ListAffectedAssets, tenantScopedMW...)
		r.GET("/cve/{cveId}/affected-assets", h.ListAffectedAssetsByCVE, tenantScopedMW...)

		// There are no writes to the shared CVE catalog: one organization must
		// not decide what every other one sees (405 for every tenant role).
		// See docs/architecture/global-catalog-trust.md.
	}, baseMiddlewares...)

	// Build tenant middleware chain from JWT token (used by /findings group below)
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// The vulnerability page (docs/architecture/vulnerability-page.md): one
	// exposure answer per vulnerability, addressed by its CVE or an advisory
	// id the signed feed aliases to one. Finding counts run as the caller
	// (the findings list's own filter), so findings:read as well, under the
	// heavy-read limiter like the findings stats.
	router.Group("/api/v1/vulnerability-exposures", func(r Router) {
		pageMW := []Middleware{middleware.RequireAll(permission.VulnerabilitiesRead, permission.FindingsRead), heavyReads.Middleware()}
		// The list: one row per CVE over the same compiled filter.
		r.GET("/", h.ListCVEExposures, pageMW...)
		// Bulk actions on selected rows (the open findings of the selected
		// CVEs that the list's filter selects for the caller): each needs the
		// single-finding permission of the action it runs. The export is the
		// findings export (findings:export, one per user, audited).
		r.GET("/export", h.ExportCVEExposures,
			middleware.RequireAll(permission.VulnerabilitiesRead, permission.FindingsRead, permission.FindingsExport), heavyReads.Middleware())
		r.POST("/exception/preview", h.PreviewCVEException,
			middleware.RequireAll(permission.VulnerabilitiesRead, permission.FindingsRead, permission.FindingsWrite), heavyReads.Middleware())
		r.POST("/exception", h.RequestCVEException,
			middleware.RequireAll(permission.VulnerabilitiesRead, permission.FindingsRead, permission.FindingsWrite), heavyReads.Middleware())
		r.POST("/retests", h.RetestCVEs,
			middleware.RequireAll(permission.VulnerabilitiesRead, permission.FindingsRead, permission.FindingsVerify), heavyReads.Middleware())
		r.GET("/{vuln_id}", h.GetCVEExposure, pageMW...)
		r.GET("/{vuln_id}/assets", h.ListCVEExposureAssets, pageMW...)
	}, tenantMiddlewares...)

	// Finding routes - tenant from JWT token
	router.Group("/api/v1/findings", func(r Router) {
		// Read operations
		// Limited, because a page counts its matches and may run a search, but
		// with slots of its own: it does not wait behind the figures.
		r.GET("/", h.ListFindings, middleware.Require(permission.FindingsRead), listReads.Middleware())

		// Stats endpoint (must be before /{id} to avoid route conflicts)
		r.GET("/stats", h.GetFindingStats, middleware.Require(permission.FindingsRead), heavyReads.Middleware())
		// The list's quick views with the caller's counts (one scoped statement).
		r.GET("/reviewer-counts", h.GetFindingReviewerCounts, middleware.Require(permission.FindingsRead), heavyReads.Middleware())
		r.GET("/quick-views", h.FindingQuickViews, middleware.Require(permission.FindingsRead), heavyReads.Middleware())

		// The FilterDocument form of the list (RFC-048): read-only, same
		// permission and scope as GET /findings.
		r.POST("/search", h.SearchFindings, middleware.Require(permission.FindingsRead))

		// Server-side export (RFC-048): the list's filter, scoped, streamed,
		// one per user at a time, audit-logged.
		r.GET("/export", h.ExportFindings, middleware.Require(permission.FindingsExport))
		r.POST("/export", h.ExportFindingsDocument, middleware.Require(permission.FindingsExport))

		// Groups + Related CVEs (must be before /{id})
		if findingActionsHandler != nil {
			r.GET("/groups", findingActionsHandler.ListFindingGroups, middleware.Require(permission.FindingsRead), heavyReads.Middleware())
			r.GET("/related-cves/{cveId}", findingActionsHandler.GetRelatedCVEs, middleware.Require(permission.FindingsRead))
		}

		// Bulk operations (must be before /{id})
		// Each needs the single-item permission too: bulk_update widens the
		// reach of a move, it does not replace the right to make it.
		r.POST("/bulk/status", h.BulkUpdateFindingsStatus, middleware.RequireAll(permission.FindingsBulkUpdate, permission.FindingsStatus), requireStepUpWhenClosing())
		r.POST("/bulk/assign", h.BulkAssignFindings, middleware.RequireAll(permission.FindingsBulkUpdate, permission.FindingsAssign))
		// "Select all matching": the same gates, the filter recompiled in the
		// caller's scope, an expected-count guard, a cap of 10,000 and an
		// operation above 1,000 (docs/architecture/findings-bulk-by-filter.md).
		r.POST("/bulk/by-filter/status", h.BulkUpdateFindingsStatusByFilter,
			middleware.RequireAll(permission.FindingsBulkUpdate, permission.FindingsStatus), requireStepUpWhenClosing())
		r.POST("/bulk/by-filter/assignee", h.BulkAssignFindingsByFilter,
			middleware.RequireAll(permission.FindingsBulkUpdate, permission.FindingsAssign))
		// Who checks them. Giving or taking from somebody needs
		// findings:assign as well: the service asks, for each finding.
		r.POST("/bulk/reviewer", h.BulkSetFindingReviewer, middleware.RequireAll(permission.FindingsBulkUpdate, permission.FindingsVerify))
		r.POST("/bulk/by-filter/reviewer", h.BulkSetFindingReviewerByFilter,
			middleware.RequireAll(permission.FindingsBulkUpdate, permission.FindingsVerify))
		// Bulk "Dismiss" (false positive / accepted risk): each finding under
		// the single-request approval policy, a group for the rest, step-up
		// above 25 decided alone in the service; undo by its creator.
		r.POST("/bulk-dismissals/preview", h.PreviewBulkDismiss, middleware.RequireAll(permission.FindingsBulkUpdate, permission.FindingsWrite))
		r.POST("/bulk-dismissals", h.BulkDismiss, middleware.RequireAll(permission.FindingsBulkUpdate, permission.FindingsWrite))
		r.POST("/bulk-dismissals/{id}/reopen", h.UndoBulkDismiss, middleware.RequireAll(permission.FindingsBulkUpdate, permission.FindingsWrite))

		// Remediation groups (RFC-015): one fix → many findings (must be before /{id}).
		if remediationGroupHandler != nil {
			r.GET("/remediation-groups", remediationGroupHandler.ListGroups, middleware.Require(permission.FindingsRead))
			r.POST("/remediation-groups/{key}/resolve", remediationGroupHandler.ResolveGroup, middleware.Require(permission.FindingsWrite))
		}

		// Actions (must be before /{id})
		if findingActionsHandler != nil {
			r.POST("/actions/fix-applied", findingActionsHandler.FixApplied, middleware.Require(permission.FindingsFixApply))
			r.POST("/actions/verify", findingActionsHandler.Verify, middleware.Require(permission.FindingsVerify))
			r.POST("/actions/reject-fix", findingActionsHandler.RejectFix, middleware.Require(permission.FindingsVerify))
			r.POST("/actions/assign-to-owners", findingActionsHandler.AssignToOwners, middleware.Require(permission.FindingsAssign))
		}

		// Ready to close and Recently auto-closed (must be before /{id}).
		// Reads and decisions run in the caller's data scope; confirming more
		// than one proposal at once needs a recent re-authentication.
		r.GET("/closure/proposals", h.ListClosureProposals, middleware.Require(permission.FindingsRead))
		r.POST("/closure/proposals/decide", h.DecideClosureProposals, middleware.Require(permission.FindingsVerify), requireStepUpWhenConfirming())
		r.GET("/closure/auto-closed", h.ListRecentlyAutoClosed, middleware.Require(permission.FindingsRead))

		// Compliance check state (must be before /{id}): the posture per
		// benchmark, a benchmark's controls and a control's assets, in the
		// caller's data scope.
		r.GET("/compliance/benchmarks", h.ListComplianceBenchmarks, middleware.Require(permission.FindingsRead))
		r.GET("/compliance/benchmarks/{key}/controls", h.ListComplianceControls, middleware.Require(permission.FindingsRead))
		r.GET("/compliance/benchmarks/{key}/assets", h.ListComplianceControlAssets, middleware.Require(permission.FindingsRead))

		// Single finding operations
		r.GET("/{id}", h.GetFinding, middleware.Require(permission.FindingsRead))
		r.GET("/{id}/view", findingView.View, middleware.Require(permission.FindingsRead))
		// Priority explainability: why does this finding hold its P-class?
		r.GET("/{id}/priority-explanation", h.ExplainPriority, middleware.Require(permission.FindingsRead))
		// Why this is one finding: recipe and field names of its key, the tools
		// that reported it, the merged duplicates in the caller's scope.
		r.GET("/{id}/identity", h.GetFindingIdentity, middleware.Require(permission.FindingsRead))
		// What each source reported (per-source records), side by side where
		// they disagree; same scope as the detail, the sensor per sensors:read.
		r.GET("/{id}/source-records", h.GetFindingSources, middleware.Require(permission.FindingsRead))
		// The history of the benchmark control a compliance finding fails;
		// same scope as the detail.
		r.GET("/{id}/compliance-history", h.GetFindingComplianceHistory, middleware.Require(permission.FindingsRead))

		// Write operations
		r.POST("/", h.CreateFinding, middleware.Require(permission.FindingsWrite))
		// findings:fix_apply alone starts and claims the caller's own fixes;
		// the transition engine refuses every other move.
		r.PATCH("/{id}/status", h.UpdateFindingStatus, middleware.RequireAny(permission.FindingsStatus, permission.FindingsFixApply), requireStepUpWhenClosingOne(), handler.FindingIfMatch)
		r.POST("/{id}/reopen", h.ReopenAutoClosedNotFixed, middleware.Require(permission.FindingsStatus))
		// The transition engine: the caller's allowed moves of one finding,
		// and a bulk dry run. Reading them needs only findings:read; each
		// decision states what the move itself would need.
		r.GET("/{id}/transitions", h.GetFindingTransitions, middleware.Require(permission.FindingsRead))
		r.POST("/transitions/preview", h.EvaluateFindingTransitions, middleware.Require(permission.FindingsRead))
		// How the finding can be verified (advisory; the engine enforces).
		r.GET("/{id}/verification", h.GetFindingVerificationPlan, middleware.Require(permission.FindingsRead))

		// Assignment operations
		r.GET("/{id}/assignable", h.ListAssignableMembers, middleware.Require(permission.FindingsAssign))
		r.POST("/{id}/assign", h.AssignFinding, middleware.Require(permission.FindingsAssign), handler.FindingIfMatch)
		r.POST("/{id}/unassign", h.UnassignFinding, middleware.Require(permission.FindingsAssign), handler.FindingIfMatch)

		// Who checks the finding. Letting go of one's own place needs no more
		// than reading it; the service asks for the rest.
		r.GET("/{id}/possible-reviewers", h.ListPossibleReviewers, middleware.RequireAll(permission.FindingsVerify, permission.FindingsAssign))
		r.PUT("/{id}/reviewer", h.SetFindingReviewer, middleware.Require(permission.FindingsVerify))
		r.DELETE("/{id}/reviewer", h.ClearFindingReviewer, middleware.Require(permission.FindingsRead))

		// Classification and severity
		// Re-scoring is its own permission (findings:severity), so the person
		// who fixes a finding need not be able to lower its severity.
		r.PATCH("/{id}/classify", h.ClassifyFinding, middleware.Require(permission.FindingsSeverity), handler.FindingIfMatch)
		r.PATCH("/{id}/severity", h.UpdateFindingSeverity, middleware.Require(permission.FindingsSeverity), handler.FindingIfMatch)
		// A severity downgrade waiting for approval: approving or rejecting it
		// is an approval decision (findings:approve, eligibility checked by
		// the approval policy in the service); the requester withdraws it.
		r.POST("/{id}/severity-requests/{request_id}/approve", h.ApproveSeverityRequest, middleware.Require(permission.FindingsApprove), requireStepUpSensitive())
		r.POST("/{id}/severity-requests/{request_id}/reject", h.RejectSeverityRequest, middleware.Require(permission.FindingsApprove))
		r.POST("/{id}/severity-requests/{request_id}/cancel", h.CancelSeverityRequest, middleware.Require(permission.FindingsSeverity))

		// Triage and verification. Confirming a finding is a status change
		// (PATCH /{id}/status): one gate per action.
		// Mark duplicate (RFC-043 §9): a triage decision that folds the finding
		// in the body into this one; merging with an approval disposition
		// also needs findings:approve (checked in the service).
		// Duplicate candidates (RFC-121): suggestions for that decision,
		// computed inside the caller's data scope; nothing is merged.
		r.GET("/{id}/duplicate-candidates", h.GetFindingDuplicateCandidates, middleware.Require(permission.FindingsTriage))
		r.POST("/{id}/duplicates", h.AddFindingDuplicate, middleware.Require(permission.FindingsTriage))
		// Bug-bounty report fields (RFC-121): an edit of the finding; a
		// reward or disclosure change also needs findings:triage (checked in
		// the service, 403 naming it).
		r.PUT("/{id}/bounty-report", h.UpdateFindingBountyReport, middleware.Require(permission.FindingsWrite), handler.FindingIfMatch)
		// Cross-rule correlation (research/134 section 12): the detections of
		// one issue; un-duplicating a correlated detection and confirming a
		// suggestion are triage decisions.
		r.GET("/{id}/detections", h.GetFindingDetections, middleware.Require(permission.FindingsRead))
		r.POST("/{id}/correlation/release", h.ReleaseFindingCorrelation, middleware.Require(permission.FindingsTriage))
		r.POST("/{id}/correlation/approve", h.ConfirmFindingCorrelation, middleware.Require(permission.FindingsTriage))
		// Same-issue groups: findings other tools report for the same issue,
		// linked without being merged; unlinking is audited.
		r.GET("/{id}/issue-links", h.GetFindingIssueLinks, middleware.Require(permission.FindingsRead))
		r.DELETE("/{id}/issue-links/{other}", h.UnlinkFindingIssue, middleware.Require(permission.FindingsTriage))
		// Verify marks the fix of a RESOLVED finding as verified (it does not
		// move the status). It needs findings:verify, the same permission a
		// direct resolve needs, so a developer role holding findings:write
		// cannot sign off its own fix. The service also refuses anything that
		// is not resolved (409), keeps the first verifier, refuses the person
		// who resolved the finding while another person may verify it, and
		// writes a finding.verified audit row and a timeline entry.
		r.POST("/{id}/verify", h.VerifyFinding, middleware.Require(permission.FindingsVerify), handler.FindingIfMatch)

		// The whole-asset "request verification scan" is retired (RFC-039 D4):
		// Retest now (POST /{id}/retests) re-runs the finding's own check.
		if findingActionsHandler != nil {
			// CTEM Stage-4: dispatch a validation (safe-check) job for this finding.
			// An active probe whose outcome is applied to the finding: the same
			// segregation-of-duties permission as a retest (findings:verify).
			r.POST("/{id}/validate", findingActionsHandler.RequestValidation, middleware.Require(permission.FindingsVerify))
		}

		// Tags
		r.PUT("/{id}/tags", h.SetFindingTags, middleware.Require(permission.FindingsWrite), handler.FindingIfMatch)

		// Data flows (attack paths / taint tracking)
		r.GET("/{id}/dataflows", h.GetFindingDataFlows, middleware.Require(permission.FindingsRead))

		// Manual remediation steps (append-preserving) on generic findings.
		// NOTE: manual evidence lives on the /{id}/evidence mount registered by
		// registerValidationRoutes (chi forbids a second mount on that path).
		r.POST("/{id}/remediation/steps", h.AddRemediationStep, middleware.Require(permission.FindingsWrite), handler.FindingIfMatch)

		// CTEM Mobilization guidance: definition of done + acceptable fixes.
		r.PATCH("/{id}/remediation", h.UpdateRemediation, middleware.Require(permission.FindingsWrite), handler.FindingIfMatch)

		// Jira: open a ticket for a finding.
		if jiraHandler != nil {
			r.POST("/{id}/create-ticket", jiraHandler.CreateTicket, middleware.Require(permission.FindingsWrite))
			// Where that ticket goes and what is sent, before it is created.
			// The permission of the create: it names only projects tickets of
			// this finding can go to, and no integration setting.
			if jiraHandler.HasTicketOptions() {
				r.GET("/{id}/ticket-options", jiraHandler.GetTicketOptions, middleware.Require(permission.FindingsWrite))
			}
			// Ticket links: the finding's linked issues; link an existing
			// issue of the organization's Jira site; unlink. Linking also
			// needs findings:fix_apply: moving a linked issue to Done is a
			// fix claim, which a member without that permission could not
			// make directly. Unlinking needs the same two permissions.
			r.GET("/{id}/ticket-links", jiraHandler.ListTicketLinks, middleware.Require(permission.FindingsRead))
			// Why the automatic path has not filed an issue yet (holds).
			r.GET("/{id}/ticket-holds", jiraHandler.ListTicketHolds, middleware.Require(permission.FindingsRead))
			// Where the finding's issue would go (its ticket route), and the
			// same with draft routes for the route editor's test, which also
			// needs the right to edit routes.
			if jiraHandler.HasTicketRoutes() {
				r.GET("/{id}/ticket-route", jiraHandler.GetFindingTicketRoute, middleware.Require(permission.FindingsRead))
				r.POST("/{id}/ticket-route/test", jiraHandler.TestFindingTicketRoute,
					middleware.RequireAll(permission.FindingsRead, permission.IntegrationsManage))
			}
			r.POST("/{id}/ticket-links", jiraHandler.LinkTicketIssue, middleware.RequireAll(permission.FindingsWrite, permission.FindingsFixApply))
			r.DELETE("/{id}/ticket-links/{link_id}", jiraHandler.UnlinkTicketIssue, middleware.RequireAll(permission.FindingsWrite, permission.FindingsFixApply))
		}

		// Delete operations
		r.DELETE("/{id}", h.DeleteFinding, middleware.Require(permission.FindingsDelete), requireStepUpSensitive())
	}, tenantMiddlewares...)

	// Operations (docs/architecture/operations.md): long-running work a person
	// started, read back by its creator only (404 for anyone else). The only
	// kinds today are bulk changes of findings, so reading one needs
	// findings:read.
	router.Group("/api/v1/operations", func(r Router) {
		r.GET("/{id}", h.GetOperation, middleware.Require(permission.FindingsRead))
	}, tenantMiddlewares...)

	// The findings filter contract (RFC-048): fields, operators, limits.
	router.Group("/api/v1/meta/filters", func(r Router) {
		r.GET("/findings", h.FindingFilterMeta, middleware.Require(permission.FindingsRead))
	}, tenantMiddlewares...)

	// Asset-scoped finding routes
	router.Group("/api/v1/assets/{id}/findings", func(r Router) {
		r.GET("/", h.ListAssetFindings, middleware.Require(permission.FindingsRead))
	}, tenantMiddlewares...)

	// Finding comment routes - tenant from JWT token
	router.Group("/api/v1/findings/{id}/comments", func(r Router) {
		r.GET("/", h.ListComments, middleware.Require(permission.FindingsRead))
		r.POST("/", h.AddComment, middleware.Require(permission.FindingsComment))
		r.PUT("/{comment_id}", h.UpdateComment, middleware.Require(permission.FindingsComment))
		r.DELETE("/{comment_id}", h.DeleteComment, middleware.Require(permission.FindingsComment))
	}, tenantMiddlewares...)

	// Emoji reactions on finding comments. Same permission as posting a
	// comment (findings:comment); the service also requires read access to the comment's finding
	// (data scope, pentest campaign membership). Rate limited per user.
	reactionRL := middleware.NewRateLimiter(&config.RateLimitConfig{
		Enabled:         true,
		RequestsPerSec:  commentReactionsPerMinute / 60.0,
		Burst:           commentReactionsPerMinute,
		CleanupInterval: 5 * time.Minute,
	}, nil)
	router.Group("/api/v1/comments/{comment_id}/reactions", func(r Router) {
		r.POST("/", h.AddCommentReaction, middleware.Require(permission.FindingsComment), reactionRL.UserMiddleware())
		r.DELETE("/{emoji}", h.RemoveCommentReaction, middleware.Require(permission.FindingsComment), reactionRL.UserMiddleware())
	}, tenantMiddlewares...)

	// Finding approval routes - tenant from JWT token
	router.Group("/api/v1/findings/{id}/approvals", func(r Router) {
		r.GET("/", h.ListFindingApprovals, middleware.Require(permission.FindingsRead))
		r.POST("/", h.RequestApproval, middleware.RequireAny(permission.FindingsWrite, permission.FindingsRequest))
		// How a false positive on this finding is decided now (the request
		// dialog says when no second person is needed).
		r.GET("/policy", h.GetFalsePositivePolicy, middleware.Require(permission.FindingsRead))
	}, tenantMiddlewares...)

	// Review flags of a decided finding ("Needs a second look"): read with
	// findings:read; keep the decision (the flags clear, the decision stands)
	// with findings:approve. The service checks the data scope (404), the
	// note, AI agents and the asker of a two-person decision.
	router.Group("/api/v1/findings/{id}/decision-reviews", func(r Router) {
		r.GET("/", h.ListDecisionReviews, middleware.Require(permission.FindingsRead))
		r.POST("/keep", h.KeepDecision, middleware.Require(permission.FindingsApprove))
	}, tenantMiddlewares...)

	// "Kept open": who keeps the finding open against a proposed closing, read
	// with findings:read; taken back with findings:verify, the right that made
	// the choice. The service checks the data scope (404).
	router.Group("/api/v1/findings/{id}/kept-open", func(r Router) {
		r.GET("/", h.GetKeptOpen, middleware.Require(permission.FindingsRead))
		r.DELETE("/", h.EndKeptOpen, middleware.Require(permission.FindingsVerify))
	}, tenantMiddlewares...)

	// The close waiting on one finding, shown on its page. Deciding it stays
	// with closure-review/decide (findings:verify).
	router.Group("/api/v1/findings/{id}/closure-proposal", func(r Router) {
		r.GET("/", h.GetClosureProposal, middleware.Require(permission.FindingsRead))
	}, tenantMiddlewares...)

	// Approval management routes - tenant from JWT token
	router.Group("/api/v1/approvals", func(r Router) {
		r.GET("/", h.ListApprovals, middleware.Require(permission.FindingsRead))
		r.POST("/{id}/approve", h.ApproveApproval, middleware.Require(permission.FindingsApprove), requireStepUpSensitive())
		r.POST("/{id}/reject", h.RejectApproval, middleware.Require(permission.FindingsApprove))
		r.POST("/{id}/cancel", h.CancelApproval, middleware.RequireAny(permission.FindingsWrite, permission.FindingsRequest))
		r.POST("/{id}/remind", h.RemindApprovals, middleware.RequireAny(permission.FindingsWrite, permission.FindingsRequest))
		// The sole member's own approval: findings:approve, and the service
		// checks owner, sole active person, fresh authenticator code, reason.
		r.POST("/{id}/self-approve", h.SelfApproveApproval, middleware.Require(permission.FindingsApprove))
		// Group exceptions (RFC-111 §7): read with findings:read, decide
		// with findings:approve, cancel (the requester) with findings:write;
		// the service checks every member is in the caller's data scope.
		r.GET("/batches", h.ListApprovalBatches, middleware.Require(permission.FindingsRead))
		r.GET("/batches/{id}", h.GetApprovalBatch, middleware.Require(permission.FindingsRead))
		r.POST("/batches/{id}/approve", h.ApproveApprovalBatch, middleware.Require(permission.FindingsApprove), requireStepUpSensitive())
		r.POST("/batches/{id}/reject", h.RejectApprovalBatch, middleware.Require(permission.FindingsApprove))
		r.POST("/batches/{id}/cancel", h.CancelApprovalBatch, middleware.Require(permission.FindingsWrite))
		// The sole member's own group: findings:approve; the service checks
		// owner, sole active person, fresh authenticator code, reason and
		// every member in scope.
		r.POST("/batches/{id}/self-approve", h.SelfApproveApprovalBatch, middleware.Require(permission.FindingsApprove))
		// Leave one member out (reject it with a reason); the rest stays
		// pending. The service refuses the group's requester.
		r.POST("/batches/{id}/items/{finding_id}/reject", h.LeaveOutApprovalBatchMember, middleware.Require(permission.FindingsApprove))
		// Decide many at once: each id goes through its single path; one
		// step-up for the whole approve call.
		r.POST("/bulk/approve", h.BulkApproveApprovals, middleware.Require(permission.FindingsApprove), requireStepUpSensitive())
		r.POST("/bulk/reject", h.BulkRejectApprovals, middleware.Require(permission.FindingsApprove))
	}, tenantMiddlewares...)

	// The organization's finding approval settings: read with findings:read;
	// change only by an owner or administrator holding settings:write (lowering a
	// level or relaxing the policy: the owner alone, checked in the handler), with a
	// recent re-authentication (audited, approvers told).
	router.Group("/api/v1/organization/settings/finding-approvals", func(r Router) {
		r.GET("/", h.GetFindingApprovalSettings, middleware.Require(permission.FindingsRead))
		r.PATCH("/", h.UpdateFindingApprovalSettings, middleware.RequireAdmin(), middleware.Require(permission.SettingsWrite), requireStepUpSensitive())
	}, tenantMiddlewares...)
}

// registerFindingActivityRoutes registers finding activity endpoints.
// Activities are tenant-scoped (tenant from JWT token) and APPEND-ONLY.
// Rate limiting is applied to prevent enumeration and DoS attacks.
// Real-time updates are delivered via WebSocket (see registerWebSocketRoutes in misc.go).
func registerFindingActivityRoutes(
	router Router,
	h *handler.FindingActivityHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	rateLimiter *middleware.FindingActivityRateLimiter,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Add rate limiting middleware if enabled
	if rateLimiter != nil {
		tenantMiddlewares = append(tenantMiddlewares, rateLimiter.ListMiddleware())
	}

	// Finding activity routes - tenant from JWT token
	router.Group("/api/v1/findings/{id}/activities", func(r Router) {
		r.GET("/", h.ListActivities, middleware.Require(permission.FindingsRead))
		// Note: Activities are created automatically via service hooks, not via direct API
		// Real-time updates are delivered via WebSocket channel: finding:{id}
	}, tenantMiddlewares...)
}

// registerAICheckRoutes registers AI checks of many findings. Who may see or
// change one check is decided in the service: the person it runs for, and
// administrators.
func registerAICheckRoutes(router Router, h *handler.AICheckHandler, authMiddleware, userSyncMiddleware, moduleGate Middleware) {
	if h == nil {
		return
	}
	chain := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/findings/ai-checks", func(r Router) {
		read := middleware.RequireAll(permission.FindingsRead, permission.AITriageRead)
		ask := middleware.RequireAll(permission.FindingsWrite, permission.FindingsBulkUpdate, permission.AITriageTrigger)
		// A dismissal also needs findings:write, a confirmation findings:status.
		decide := middleware.RequireAll(permission.FindingsRead, permission.AITriageRead, permission.FindingsBulkUpdate)
		r.GET("/", h.List, read)
		// Work of the AI also needs its person on the list of who can use AI.
		use := requireAI(aiaccess.Use)
		r.POST("/", h.Create, ask, use)
		r.GET("/{id}", h.Get, read)
		r.PATCH("/{id}", h.Update, ask, use)
		r.POST("/{id}/start", h.Start, ask, use)
		r.POST("/{id}/run", h.Run, ask, use)
		r.POST("/{id}/suspend", h.Pause, ask)
		r.POST("/{id}/reactivate", h.Continue, ask, use)
		r.POST("/{id}/cancel", h.Stop, ask)
		r.POST("/{id}/visits", h.Opened, read)
		r.POST("/{id}/claim", h.TakeOver, middleware.RequireAdmin(), ask, use)
		r.GET("/{id}/trial", h.Trial, read)
		r.GET("/{id}/trial/summary", h.Summary, read)
		r.POST("/{id}/trial/additions", h.Enlarge, ask, use)
		r.POST("/{id}/judgements/{finding_id}", h.Judge, ask)
		r.GET("/{id}/unanswered", h.Unanswered, read)
		r.GET("/{id}/answer-groups", h.Groups, read)
		r.GET("/{id}/answer-groups/{key}", h.Group, read)
		r.POST("/{id}/answer-groups/{key}/preview", h.Preview, decide)
		r.POST("/{id}/answer-groups/{key}/apply", h.Decide, decide)
		r.GET("/{id}/answers/{finding_id}", h.Open, read)
		r.GET("/{id}/one-by-one", h.OneByOne, read)
		r.GET("/{id}/export", h.Export, middleware.RequireAll(permission.FindingsRead, permission.AITriageRead, permission.FindingsExport))
	}, chain...)
	// Everybody who may open the finding sees that the AI is at it.
	router.Group("/api/v1/findings/{id}/ai-check", func(r Router) {
		r.GET("/", h.AtIt, middleware.Require(permission.FindingsRead))
	}, chain...)
}

// registerAITriageRoutes registers AI triage endpoints.
// AI triage is tenant-scoped (tenant from JWT token).
// What a person and an organization may have waiting is bounded by the queue
// (docs/specs/ai-work-queue.md), not by requests a minute.
//
// Endpoints:
// - POST /api/v1/findings/{id}/ai-triage - Request AI triage for a finding
// - POST /api/v1/findings/ai-triage - Request AI triage for several findings, all or none
// - POST /api/v1/findings/ai-triage/bulk - the same under its retired path
// - DELETE /api/v1/findings/{id}/ai-triage/request - Take one's own request back
// - GET /api/v1/findings/ai-triage/requests - One's own questions of the last 30 days
// - PUT /api/v1/findings/{id}/ai-triage/look - Looked at an answer, the finding stays as it is
// - DELETE /api/v1/findings/ai-triage/requests - Take all of one's own back
// - DELETE /api/v1/findings/{id}/ai-triage/waiting - Cancel a waiting run (administrators)
// - GET, PUT /api/v1/organization/settings/ai/queue - Figures and pause
// - GET /api/v1/findings/{id}/ai-triage - Get latest triage result
// - GET /api/v1/findings/{id}/ai-triage/history - Get triage history
// - GET /api/v1/findings/{id}/ai-triage/{triageId} - Get specific triage result
// - GET /api/v1/findings/ai-triage/config - Get AI configuration info
func registerAITriageRoutes(
	router Router,
	h *handler.AITriageHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build tenant middleware chain from JWT token; the ai_triage module gate
	// runs after tenant extraction so it can read the tenant.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	// AI triage routes - tenant from JWT token. Whoever may open the finding reads
	// what an AI wrote about it, as a colleague's comment.
	router.Group("/api/v1/findings/{id}/ai-triage", func(r Router) {
		// Get latest triage result (must be before /{triageId} to avoid conflicts)
		r.GET("/", h.GetTriageResult, middleware.Require(permission.FindingsRead))

		// Get triage history (must be before /{triageId} to avoid conflicts)
		r.GET("/history", h.ListTriageHistory, middleware.Require(permission.FindingsRead))

		// Get specific triage result by ID
		r.GET("/{triageId}", h.GetTriageResultByID, middleware.Require(permission.FindingsRead))

		// A person looked at an answer and leaves the finding as it is.
		r.PUT("/look", h.LookAtAnswer, middleware.Require(permission.FindingsWrite))

		r.DELETE("/request", h.CancelRequest, middleware.RequireAll(permission.FindingsWrite, permission.AITriageTrigger))
		r.DELETE("/waiting", h.CancelRun, middleware.RequireAdmin(), middleware.Require(permission.SettingsWrite))
	}, tenantMiddlewares...)

	with := func(checks ...Middleware) []Middleware { return append(slices.Clone(tenantMiddlewares), checks...) }
	router.POST("/api/v1/findings/{id}/ai-triage", h.RequestTriage,
		with(middleware.RequireAll(permission.FindingsWrite, permission.AITriageTrigger), requireAI(aiaccess.Use))...)
	router.POST("/api/v1/findings/ai-triage", h.RequestBulkTriage,
		with(middleware.RequireAll(permission.FindingsWrite, permission.FindingsBulkUpdate, permission.AITriageTrigger), requireAI(aiaccess.Use))...)
	router.GET("/api/v1/findings/ai-triage/requests", h.ListOwnQuestions,
		with(middleware.Require(permission.FindingsRead))...)
	router.DELETE("/api/v1/findings/ai-triage/requests", h.CancelRequests,
		with(middleware.RequireAll(permission.FindingsWrite, permission.AITriageTrigger))...)

	// The queue. ai:settings:limit pauses it, in one press and without a code;
	// the service leaves continuing to owners and administrators.
	router.GET("/api/v1/organization/settings/ai/queue", h.GetQueue,
		with(middleware.RequireAny(permission.AISettingsRead, permission.AISettingsLimit))...)
	router.PUT("/api/v1/organization/settings/ai/queue", h.UpdateQueue,
		with(middleware.Require(permission.AISettingsLimit))...)

	// Several findings under the retired path: documented publicly, so it
	// carries Deprecation/Sunset headers until it is removed.
	bulkTriageDeprecated := middleware.Deprecated(middleware.Deprecation{
		Plane:        "user",
		Route:        "findings_ai_triage_bulk",
		Successor:    "/api/v1/findings/ai-triage",
		DeprecatedAt: time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC),
		SunsetAt:     time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
	})
	router.POST("/api/v1/findings/ai-triage/bulk", h.RequestBulkTriage,
		append([]Middleware{bulkTriageDeprecated},
			with(middleware.RequireAll(permission.FindingsWrite, permission.FindingsBulkUpdate, permission.AITriageTrigger), requireAI(aiaccess.Use))...)...)

	// AI triage config endpoint - returns current AI mode, provider, model
	router.GET("/api/v1/findings/ai-triage/config", h.GetConfig,
		append(tenantMiddlewares, middleware.RequireAll(permission.FindingsRead, permission.AITriageRead))...)
}
