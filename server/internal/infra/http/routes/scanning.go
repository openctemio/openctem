package routes

import (
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// IngestMaxConcurrentPerTenant caps in-flight report-ingest requests per
// tenant (see middleware.TenantConcurrencyLimiter).
const IngestMaxConcurrentPerTenant = 8

// IngestMaxConcurrentPerSensor caps one sensor's result uploads in flight
// (research/191 R-1): a sensor's outbox delivers one or two at a time, so
// more is a misbehaving or hostile sensor holding memory.
const IngestMaxConcurrentPerSensor = 2

// ingestMiddlewareChain orders the ingest middlewares so the cheap rejections
// (per-tenant rate limit, per-tenant concurrency cap) run BEFORE the body is
// decompressed. Decompression buffers up to 100MB per request; when the limiter
// ran after it, a throttled tenant still made the server inflate every rejected
// body. nil limiters are skipped. Used by the CI run upload (routes/ci.go).
func ingestMiddlewareChain(
	rateLimiter *middleware.TelemetryRateLimiter,
	concurrency *middleware.TenantConcurrencyLimiter,
	bodyLimit, decompress Middleware,
) []Middleware {
	chain := make([]Middleware, 0, 4)
	if rateLimiter != nil {
		chain = append(chain, rateLimiter.Middleware())
	}
	if concurrency != nil {
		concurrency.ShareTurns(rateLimiter)
		chain = append(chain, concurrency.Middleware())
	}
	return append(chain, bodyLimit, decompress)
}

// registerCommandRoutes registers command management endpoints.
// Commands are server-side instructions sent to sensors.
func registerCommandRoutes(
	router Router,
	h *handler.CommandHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Command routes - tenant from JWT token (admin interface)
	router.Group("/api/v1/commands", func(r Router) {
		// Read operations
		r.GET("/", h.List, middleware.Require(permission.CommandsRead))
		// Any command's logs (research/62); a command about a finding also
		// needs findings:read and the finding in scope (in the handler).
		r.GET("/{id}/logs", h.GetLogs, middleware.Require(permission.CommandsRead))

		// Write operations
		r.POST("/", h.Create, middleware.Require(permission.CommandsWrite))
		// A single command is no longer read, canceled or deleted here: a
		// scan run is canceled as a whole (POST /api/v1/scan-runs/{id}/cancel).
	}, tenantMiddlewares...)
}

// registerSensorManagementRoutes registers sensor management endpoints.
// Sensors are the scanners, agents and collectors that run on the customer
// side and authenticate to the platform with their own key (RFC-023 D18).
//
//sensorrename:keep ("agents" here is the endpoint role)
func registerSensorManagementRoutes(
	router Router,
	h *handler.SensorHandler,
	content *handler.SensorContentHandler,
	results *handler.SensorResultHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Every route on one sensor (/{id}...) ends with own: the sensor must be
	// one of the organization's own sensors. Another organization's sensor
	// and a shared platform sensor both answer 404 (platform sensors are
	// managed from the admin console only, RFC-022).
	own := h.OwnSensor

	// Sensor management routes - tenant from JWT token
	router.Group("/api/v1/sensors", func(r Router) {
		// Read operations
		r.GET("/", h.List, middleware.Require(permission.SensorsRead))
		// Tenant-wide aggregated stats — must be registered BEFORE /{id} so
		// chi doesn't treat "stats" as a path param.
		r.GET("/stats", h.GetStats, middleware.Require(permission.SensorsRead))
		// Organization tool defaults: per tool, the values every one of the
		// organization's own sensors runs with unless it overrides a key.
		// Before /{id}. Saving and resetting change what every sensor's scan
		// jobs run with, so they need sensors:write (owners and
		// administrators); changing an Impact option also needs step-up.
		r.GET("/tool-defaults", h.ListToolDefaults, middleware.Require(permission.SensorsRead))
		r.PUT("/tool-defaults/{tool}", h.UpdateToolDefaults, middleware.Require(permission.SensorsWrite))
		r.DELETE("/tool-defaults/{tool}", h.ResetToolDefaults, middleware.Require(permission.SensorsWrite))
		// The organization's own sensor products (RFC-037 §13): the release
		// lines it records for sensors it builds itself. They change only
		// its own verdicts; recording one is a fleet setting, so owners and
		// administrators (sensors:write). Before /{id}.
		r.GET("/custom-products", h.ListCustomProducts, middleware.Require(permission.SensorsRead))
		r.PUT("/custom-products/{product}", h.SaveCustomProduct, middleware.Require(permission.SensorsWrite))
		r.DELETE("/custom-products/{product}", h.DeleteCustomProduct, middleware.Require(permission.SensorsWrite))
		// Scanner content (RFC-031): the tenant policy and refresh requests.
		// Before /{id} for the same reason. Writes queue commands for the
		// fleet, so they need sensors:write (owners and administrators).
		if content != nil {
			r.GET("/content-policy", content.GetPolicy, middleware.Require(permission.SensorsRead))
			r.PUT("/content-policy", content.UpdatePolicy, middleware.Require(permission.SensorsWrite))
			r.POST("/content/refresh", content.RefreshFleet, middleware.Require(permission.SensorsWrite))
			r.POST("/{id}/content/refresh", content.RefreshSensor, middleware.Require(permission.SensorsWrite), own)
		}
		// Results without a command (RFC-040 §5.3): the tenant policy and
		// the quarantine review. The preview carries asset values and finding
		// titles from the raw report, so reading it needs sensors:write too
		// (owners and administrators). Accepting applies sensor data to the
		// inventory and discarding drops it, so both, like the policy, need
		// sensors:write (owners and administrators). Before /{id}.
		if results != nil {
			r.GET("/result-policy", results.GetPolicy, middleware.Require(permission.SensorsRead))
			r.PUT("/result-policy", results.UpdatePolicy, middleware.Require(permission.SensorsWrite))
			r.GET("/quarantined-results", results.List, middleware.Require(permission.SensorsWrite))
			r.GET("/quarantined-results/{qid}", results.Get, middleware.Require(permission.SensorsWrite))
			r.POST("/quarantined-results/{qid}/approve", results.Accept, middleware.Require(permission.SensorsWrite))
			r.POST("/quarantined-results/{qid}/reject", results.Discard, middleware.Require(permission.SensorsWrite))
		}
		// Identity policy (RFC-052 D-4): bearer keys allowed or pairing
		// only. Requiring key-bound identity narrows, allowing bearer keys
		// widens (the handler checks which). Before /{id}.
		r.GET("/identity-policy", h.GetIdentityPolicy, middleware.Require(permission.SensorsRead))
		r.PUT("/identity-policy", h.SetIdentityPolicy, middleware.RequireAny(permission.SensorsGrantNarrow, permission.SensorsGrantWiden))
		// Per-sensor grants (RFC-052 §5). A change that widens needs
		// sensors:grant:widen (the service decides). Before /{id}.
		r.GET("/grant-profiles", h.ListGrantProfiles, middleware.Require(permission.SensorsRead))
		r.GET("/grant-summaries", h.ListGrantSummaries, middleware.Require(permission.SensorsRead))
		// Install commands for a sensor that pairs (the "Add sensor" panel):
		// no key; a pairing code, when given, travels in the body.
		r.GET("/install-templates", h.InstallTemplatesRead, middleware.Require(permission.SensorsPair))
		r.POST("/install-templates", h.InstallTemplates, middleware.Require(permission.SensorsPair))
		// Core infrastructure addresses the tenant's sensors reported (their
		// resolvers, gateways, own and platform addresses): the scan form
		// warns when targets cover them. Before /{id}.
		r.GET("/core-addresses", h.CoreAddresses, middleware.Require(permission.SensorsRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.SensorsRead), own)
		// Signing keys of key-bound sensors (RFC-052).
		r.GET("/{id}/keys", h.ListSigningKeys, middleware.Require(permission.SensorsRead), own)
		r.POST("/{id}/keys/{key_id}/revoke", h.RevokeSigningKey, middleware.RequireAny(permission.SensorsWrite, permission.SensorsRevoke), own)
		r.GET("/{id}/grant", h.GetGrant, middleware.Require(permission.SensorsRead), own)
		r.PUT("/{id}/grant", h.UpdateGrant, middleware.RequireAny(permission.SensorsGrantNarrow, permission.SensorsGrantWiden), own)
		// Grant suggestion: read and apply need a grant permission (the
		// service also asks for step-up on apply and never widens).
		r.GET("/{id}/grant/suggestion", h.GetGrantSuggestion, middleware.RequireAny(permission.SensorsGrantNarrow, permission.SensorsGrantWiden), own)
		r.POST("/{id}/grant/suggestion/apply", h.ApplyGrantSuggestion, middleware.RequireAny(permission.SensorsGrantNarrow, permission.SensorsGrantWiden), own)
		r.GET("/{id}/config-templates", h.GetConfigTemplates, middleware.Require(permission.SensorsRead), own)
		// Activity timeline. Audit-log items are added only for callers that
		// also hold audit:read (the handler checks it).
		r.GET("/{id}/activity", h.Activity, middleware.Require(permission.SensorsRead), own)
		// Heartbeat history (RFC-035): the Control channel sparkline.
		r.GET("/{id}/heartbeat-history", h.HeartbeatHistory, middleware.Require(permission.SensorsRead), own)
		// Manifest (RFC-033): the current one and its history.
		r.GET("/{id}/manifest", h.Manifest, middleware.Require(permission.SensorsRead), own)
		r.GET("/{id}/manifests", h.Manifests, middleware.Require(permission.SensorsRead), own)
		// Tool settings: per tool of the current manifest that declares a
		// settings schema. Saving and resetting change what the sensor's
		// scan jobs run with, so they need sensors:write (owners and
		// administrators).
		r.GET("/{id}/tool-settings", h.ListToolSettings, middleware.Require(permission.SensorsRead), own)
		r.GET("/{id}/tool-settings/{tool}/effective", h.EffectiveToolSettings, middleware.Require(permission.SensorsRead), own)
		// Read-only: resolves a scan's config, stores nothing.
		r.POST("/{id}/tool-settings/{tool}/preview", h.PreviewToolSettings, middleware.Require(permission.SensorsRead), own)
		r.PUT("/{id}/tool-settings/{tool}", h.UpdateToolSettings, middleware.Require(permission.SensorsWrite), own)
		r.DELETE("/{id}/tool-settings/{tool}", h.ResetToolSettings, middleware.Require(permission.SensorsWrite), own)
		// Setup checklist (research/26): the sensor's config report, explained
		// from the platform catalog.
		r.GET("/{id}/config-report", h.ConfigReport, middleware.Require(permission.SensorsWrite), own)
		// Readiness checklist (research/466): what still stops the sensor
		// from scanning, each item with its fix. Reads only; the
		// confinement item needs sensors:write (the handler checks it).
		r.GET("/{id}/readiness", h.Readiness, middleware.Require(permission.SensorsRead), own)

		// Available capabilities for tenant (aggregated from all accessible sensors)
		r.GET("/available-capabilities", h.GetAvailableCapabilities, middleware.Require(permission.SensorsRead))

		// Write operations. Every one of these creates, rotates or invalidates
		// a sensor key (or the sensor that owns it), so sensors:write and
		// sensors:delete are held by owners and administrators only — the
		// member and viewer seeds do not grant them (owner decision 2026-10-02).
		// Members and viewers keep the reads above.
		// Creating a sensor and regenerating its key mint a persistent
		// credential, so they need a recent sign-in (step-up), as an API key
		// does. Revoking and deleting stay one click.
		r.POST("/", h.Create, middleware.Require(permission.SensorsWrite), requireStepUpSensitive(), requireCredentialFactor())
		r.PUT("/{id}", h.Update, middleware.Require(permission.SensorsWrite), own)
		r.PUT("/{id}/position", h.SetPosition, middleware.Require(permission.SensorsWrite), own)
		r.POST("/{id}/regenerate-key", h.RegenerateAPIKey, middleware.Require(permission.SensorsWrite), requireStepUpSensitive(), requireCredentialFactor(), own)

		// Status operations (admin-controlled)
		r.POST("/{id}/activate", h.Activate, middleware.Require(permission.SensorsWrite), own)
		r.POST("/{id}/deactivate", h.Disable, middleware.Require(permission.SensorsWrite), own)
		// A pause: no new work, running jobs finish. Not a way to cut a
		// sensor off; revoking is.
		r.POST("/{id}/pause", h.Pause, middleware.Require(permission.SensorsWrite), own)
		r.POST("/{id}/resume", h.Resume, middleware.Require(permission.SensorsWrite), own)
		// Revoking only narrows: sensors:revoke suffices (RFC-052).
		r.POST("/{id}/revoke", h.Revoke, middleware.RequireAny(permission.SensorsWrite, permission.SensorsRevoke), own)

		// Delete operations
		// Deleting removes the sensor and its history and cannot be undone:
		// a recent sign-in. Revoking (above) stays the fast way to cut a
		// sensor off.
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.SensorsDelete), requireStepUpSensitive(), own)
	}, tenantMiddlewares...)

}

// registerScanZoneRoutes registers the scan zone management API (RFC-023
// Phase 1). Reads need sensors:zones:read; creating, editing and sensor
// assignment need sensors:zones:write; deleting needs sensors:zones:delete.
func registerScanZoneRoutes(
	router Router,
	h *handler.ScanZoneHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/scan-zones", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ScanZonesRead))
		// Before /{id} so chi does not read "coverage" as an id.
		r.GET("/coverage", h.Coverage, middleware.Require(permission.ScanZonesRead))
		// Read-only: computes routing for a scan about to be created.
		r.POST("/preview", h.Preview, middleware.Require(permission.ScanZonesRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ScanZonesRead))

		r.POST("/", h.Create, middleware.Require(permission.ScanZonesWrite))
		r.PATCH("/{id}", h.Update, middleware.Require(permission.ScanZonesWrite))
		r.PUT("/{id}/sensors/{sensorId}", h.AssignSensor, middleware.Require(permission.ScanZonesWrite))
		r.DELETE("/{id}/sensors/{sensorId}", h.UnassignSensor, middleware.Require(permission.ScanZonesWrite))

		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ScanZonesDelete))
	}, tenantMiddlewares...)
}

// registerToolSourceRoutes mounts the organization's tool source keys
// (docs/architecture/tool-source-keys.md). A key authenticates the
// organization to a paid outside service, so every change is gated like a
// secret store write: administrator, fresh step-up, credential factor.
func registerToolSourceRoutes(
	router Router,
	h *handler.ToolSourceHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/tool-sources", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.SecretStoreRead))
		r.PUT("/{source}/key", h.SetKey, middleware.Require(permission.SecretStoreWrite), middleware.RequireAdmin(), requireStepUpSensitive(), requireCredentialFactor())
		r.PATCH("/{source}", h.Update, middleware.Require(permission.SecretStoreWrite), middleware.RequireAdmin(), requireStepUpSensitive(), requireCredentialFactor())
		r.DELETE("/{source}/key", h.DeleteKey, middleware.Require(permission.SecretStoreDelete), middleware.RequireAdmin(), requireStepUpSensitive())
	}, tenantMiddlewares...)
}

// registerProxyPoolRoutes registers the proxy pool API for sensor scan
// traffic (docs/architecture/sensor-proxies.md). Reads need
// sensors:egress:read; pools, endpoints, credentials and the network path of
// sensors need sensors:egress:write; deleting a pool needs
// sensors:egress:delete. Write and delete are owner/admin only.
func registerProxyPoolRoutes(
	router Router,
	h *handler.ProxyPoolHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/proxy-pools", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.SensorEgressRead))
		// Before /{id} so chi does not read "assignments" as an id.
		r.GET("/assignments", h.ListAssignments, middleware.Require(permission.SensorEgressRead))
		r.PUT("/assignments/{sensor_id}", h.SetAssignment, middleware.Require(permission.SensorEgressWrite), requireStepUp())
		// The addresses scans leave from, to allowlist at a WAF (only
		// addresses the platform observed itself).
		r.GET("/scanner-addresses", h.ScannerAddresses, middleware.Require(permission.SensorEgressRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.SensorEgressRead))

		r.POST("/", h.Create, middleware.Require(permission.SensorEgressWrite), requireStepUp())
		r.PATCH("/{id}", h.Update, middleware.Require(permission.SensorEgressWrite), requireStepUp())
		r.PUT("/{id}/endpoints", h.ReplaceEndpoints, middleware.Require(permission.SensorEgressWrite), requireStepUp())
		r.PATCH("/{id}/endpoints/{endpoint_id}", h.UpdateEndpoint, middleware.Require(permission.SensorEgressWrite), requireStepUp())
		// The Test button: sensors test the endpoints (the platform never
		// connects to a proxy); one test per pool per minute.
		r.POST("/{id}/test", h.Test, middleware.Require(permission.SensorEgressWrite))
		r.GET("/{id}/tests", h.TestResults, middleware.Require(permission.SensorEgressRead))

		r.DELETE("/{id}", h.Delete, middleware.Require(permission.SensorEgressDelete), requireStepUp())
	}, tenantMiddlewares...)
}

// registerProxyTestEchoRoute registers the echo a proxy test connects to
// through each proxy: no session and no sensor key (the request leaves
// through a proxy the organization chose); the path carries the token of one
// live proxy_test command and anything else is not found. Rate limited per
// client address, which is the proxy's exit address.
func registerProxyTestEchoRoute(router Router, h *handler.ProxyTestEchoHandler) {
	cfg := middleware.DefaultAuthRateLimitConfig()
	// A pool of 64 endpoints behind one gateway tests from one address.
	cfg.TokenExchangeRatePerMin = 600
	limiter := middleware.NewDistributedAuthRateLimiter(cfg, nil, authRateLimitBackend, "proxy-test-echoes")
	router.GET("/api/v1/proxy-test-echoes/{nonce}", h.Echo, limiter.TokenExchangeMiddleware())
}

// registerScanWindowRoutes registers the scan window API (RFC-067).
// Everyone who reads scans reads the policies and evaluates targets (the
// console explains why work waits); managing policies needs
// scans:windows:manage and overriding them scans:windows:override (owner and
// admin by default; the override also needs a fresh authenticator code in
// the body).
func registerScanWindowRoutes(
	router Router,
	h *handler.ScanWindowHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/scan-window-policies", func(r Router) {
		r.GET("/", h.ListPolicies, middleware.Require(permission.ScansRead))
		r.POST("/preview", h.PreviewPolicy, middleware.Require(permission.ScansRead))
		r.GET("/{id}", h.GetPolicy, middleware.Require(permission.ScansRead))
		r.POST("/", h.CreatePolicy, middleware.Require(permission.ScanWindowsManage))
		r.PATCH("/{id}", h.UpdatePolicy, middleware.Require(permission.ScanWindowsManage))
		r.DELETE("/{id}", h.DeletePolicy, middleware.Require(permission.ScanWindowsManage))
	}, tenantMiddlewares...)

	router.Group("/api/v1/scan-windows", func(r Router) {
		r.POST("/preview", h.Evaluate, middleware.Require(permission.ScansRead))
	}, tenantMiddlewares...)

	router.Group("/api/v1/scan-window-overrides", func(r Router) {
		r.GET("/", h.ListOverrides, middleware.Require(permission.ScansRead))
		r.POST("/", h.CreateOverride, middleware.Require(permission.ScanWindowsOverride))
		r.DELETE("/{id}", h.RevokeOverride, middleware.Require(permission.ScanWindowsOverride))
	}, tenantMiddlewares...)
}

// registerScanWorkflowRoutes registers the scan workflow and scan run
// endpoints.
//
// A scan workflow is the graph of steps a Scan runs; it belongs to the
// scan_workflows module and the scans:workflows:* permissions. A scan run is
// one execution of a Scan: the Runs list, a scan's run history, task logs and
// cancel all read it, so it follows the core scans module and scans:read
// (cancel needs scans:write). A run is started only by triggering a Scan
// (POST /api/v1/scans/{id}/trigger), so every run passes the scan gate.
func registerScanWorkflowRoutes(
	router Router,
	h *handler.ScanWorkflowHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate *middleware.ModuleGate,
) {
	base := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	workflowMiddlewares := append(append([]Middleware{}, base...), moduleGate.RequireModule(moduledom.ModuleScanWorkflows))
	runMiddlewares := append(append([]Middleware{}, base...), moduleGate.RequireModule(moduledom.ModuleScans))

	router.Group("/api/v1/scan-workflows", func(r Router) {
		r.GET("/", h.ListTemplates, middleware.Require(permission.ScanWorkflowsRead))
		r.GET("/{id}", h.GetTemplate, middleware.Require(permission.ScanWorkflowsRead))

		r.POST("/", h.CreateTemplate, middleware.Require(permission.ScanWorkflowsWrite))
		r.PUT("/{id}", h.UpdateTemplate, middleware.Require(permission.ScanWorkflowsWrite))
		// Check a draft graph without saving it (the editor, while editing).
		r.POST("/verify", h.ValidateScanWorkflow, middleware.Require(permission.ScanWorkflowsWrite))

		r.POST("/{id}/activate", h.ActivateTemplate, middleware.Require(permission.ScanWorkflowsWrite))
		r.POST("/{id}/deactivate", h.DeactivateTemplate, middleware.Require(permission.ScanWorkflowsWrite))
		r.POST("/{id}/clone", h.CloneTemplate, middleware.Require(permission.ScanWorkflowsWrite))

		// The builder's draft: saved whatever its state, published when it
		// has no blocking issue.
		r.GET("/{id}/draft", h.GetDraft, middleware.Require(permission.ScanWorkflowsRead))
		r.PUT("/{id}/draft", h.SaveDraft, middleware.Require(permission.ScanWorkflowsWrite))
		r.DELETE("/{id}/draft", h.DiscardDraft, middleware.Require(permission.ScanWorkflowsWrite))
		r.POST("/{id}/publish", h.PublishDraft, middleware.Require(permission.ScanWorkflowsWrite))

		// Template updates of a copy of a system template: shown to readers,
		// applied or dismissed by writers; never applied on their own.
		r.GET("/{id}/template-update", h.GetTemplateUpdate, middleware.Require(permission.ScanWorkflowsRead))
		r.POST("/{id}/template-update/apply", h.ApplyTemplateUpdate, middleware.Require(permission.ScanWorkflowsWrite))
		r.POST("/{id}/template-update/reject", h.DismissTemplateUpdate, middleware.Require(permission.ScanWorkflowsWrite))

		r.DELETE("/{id}", h.DeleteTemplate, middleware.Require(permission.ScanWorkflowsDelete))

		r.POST("/{id}/steps", h.AddStep, middleware.Require(permission.ScanWorkflowsWrite))
		r.PUT("/{id}/steps/{stepId}", h.UpdateStep, middleware.Require(permission.ScanWorkflowsWrite))
		r.DELETE("/{id}/steps/{stepId}", h.DeleteStep, middleware.Require(permission.ScanWorkflowsDelete))
	}, workflowMiddlewares...)

	router.Group("/api/v1/scan-runs", func(r Router) {
		r.GET("/", h.ListRuns, middleware.Require(permission.ScansRead))
		// "Was this us?": the tasks that sent requests to a host or an
		// address, or whose traffic left from an address, in a window.
		r.GET("/lookup", h.LookupRunLog, middleware.Require(permission.ScansRead))
		r.GET("/{id}", h.GetRun, middleware.Require(permission.ScansRead))
		// What each task sent to each host, the checks it ran and where its
		// traffic left from.
		r.GET("/{id}/log", h.GetRunLog, middleware.Require(permission.ScansRead))
		// A run's tasks, paged by cursor (the run read embeds the first page).
		r.GET("/{id}/tasks", h.ListRunTasks, middleware.Require(permission.ScansRead))
		// One task's log lines, as its sensor sent them (RFC-029 4.4.1).
		r.GET("/{id}/tasks/{task_id}/logs", h.GetRunTaskLogs, middleware.Require(permission.ScansRead))
		// Why a queued task waits: counts and reasons; the sensors' own
		// verdicts only for sensors:read (placement.md).
		r.GET("/{id}/tasks/{task_id}/placement", h.GetRunTaskPlacement, middleware.Require(permission.ScansRead))
		// How each stage of the run was planned (counts by reason).
		r.GET("/{id}/stages", h.ListRunStages, middleware.Require(permission.ScansRead))
		// What happened to each task of the run, in order (research/62 P0-4).
		r.GET("/{id}/events", h.ListRunEvents, middleware.Require(permission.ScansRead))
		// The run drawn on its workflow version: step states, chunks, outputs.
		r.GET("/{id}/map", h.GetRunMap, middleware.Require(permission.ScansRead))
		// What one step produced, new ones first (in the caller's data scope).
		r.GET("/{id}/outputs", h.ListRunStepOutputs, middleware.Require(permission.ScansRead))
		// The scope the run relied on (RFC-065 §9): scope or program readers only.
		r.GET("/{id}/scope-snapshot", h.GetRunScopeSnapshot, middleware.Require(permission.ScansRead),
			middleware.RequireAny(permission.ScopeRead, permission.ProgramsRead))
		// Why each target was or was not scanned, names in the caller's data scope.
		r.GET("/{id}/scope-decisions", h.GetRunScopeDecisions, middleware.Require(permission.ScansRead),
			middleware.RequireAny(permission.ScopeRead, permission.ProgramsRead))

		r.POST("/{id}/cancel", h.CancelRun, middleware.Require(permission.ScansWrite))
	}, runMiddlewares...)
}

// registerScanProfileRoutes registers scan profile management endpoints.
// Scan profiles are reusable scan configurations with tool settings.
func registerScanProfileRoutes(
	router Router,
	h *handler.ScanProfileHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Scan Profile routes - tenant from JWT token
	router.Group("/api/v1/scan-profiles", func(r Router) {
		// Default profile (must be before /{id} to avoid route conflicts)
		r.GET("/default", h.GetDefault, middleware.Require(permission.ScanProfilesRead))

		// Read operations
		r.GET("/", h.List, middleware.Require(permission.ScanProfilesRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ScanProfilesRead))

		// Write operations
		r.POST("/", h.Create, middleware.Require(permission.ScanProfilesWrite))
		r.PUT("/{id}", h.Update, middleware.Require(permission.ScanProfilesWrite))
		r.PUT("/{id}/quality-gate", h.UpdateQualityGate, middleware.Require(permission.ScanProfilesWrite), middleware.RequireAdmin())
		r.POST("/{id}/evaluate-quality-gate", h.EvaluateQualityGate, middleware.Require(permission.ScanProfilesRead))
		r.POST("/{id}/set-default", h.SetDefault, middleware.Require(permission.ScanProfilesWrite), middleware.RequireAdmin())
		r.POST("/{id}/clone", h.Clone, middleware.Require(permission.ScanProfilesWrite))

		// Delete operations
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ScanProfilesDelete))
	}, tenantMiddlewares...)
}

// registerToolRoutes registers the tenant's view of the tool catalog:
// platform tools plus the tenant's own custom tools, one resource.
//
// Authorization, per action:
//   - read the catalog: scans:tools:read; the tenant's settings,
//     availability and statistics in it (include=, enabled/available
//     filters): also scans:tenant_tools:read, checked by the handler;
//   - change the tenant's settings (switch, config overrides):
//     scans:tenant_tools:write;
//   - create, change or delete the tenant's custom tools:
//     scans:tools:write / scans:tools:delete.
//
// Platform tools are managed by the platform (migrations and the seed), never
// from this tenant API: PUT and DELETE reach only the caller's own custom
// tools, and a platform tool or another tenant's tool is not found (the
// service resolves the tool by tenant and id).
func registerToolRoutes(
	router Router,
	h *handler.ToolHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/tools", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ToolsRead))
		// Bulk settings (before /{id}).
		r.PATCH("/settings", h.BulkUpdateSettings, middleware.Require(permission.TenantToolsWrite), middleware.RequireAdmin())
		r.GET("/{id}", h.Get, middleware.Require(permission.ToolsRead))
		r.PATCH("/{id}/settings", h.UpdateSettings, middleware.Require(permission.TenantToolsWrite), middleware.RequireAdmin())

		// The tenant's custom tools.
		r.POST("/", h.Create, middleware.Require(permission.ToolsWrite))
		r.PUT("/{id}", h.Update, middleware.Require(permission.ToolsWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ToolsDelete))
	}, tenantMiddlewares...)
}

// registerToolCategoryRoutes registers tool categories: platform categories
// plus the tenant's custom ones. Changes reach only the caller's own custom
// categories (a platform category or another tenant's is not found).
func registerToolCategoryRoutes(
	router Router,
	h *handler.ToolCategoryHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	router.Group("/api/v1/tool-categories", func(r Router) {
		r.GET("/", h.ListCategories, middleware.Require(permission.ToolsRead))
		r.GET("/{id}", h.GetCategory, middleware.Require(permission.ToolsRead))
		r.POST("/", h.CreateCustomCategory, middleware.Require(permission.ToolsWrite))
		r.PUT("/{id}", h.UpdateCustomCategory, middleware.Require(permission.ToolsWrite))
		r.DELETE("/{id}", h.DeleteCustomCategory, middleware.Require(permission.ToolsDelete))
	}, tenantMiddlewares...)
}

// registerCapabilityRoutes registers capability endpoints.
func registerCapabilityRoutes(
	router Router,
	h *handler.CapabilityHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// One collection: the platform capabilities and the organization's own
	// custom ones (source=platform|custom). include=usage replaces the former
	// usage-stats routes. Custom capabilities are created, changed and deleted
	// with the custom-tool permissions; a platform capability or another
	// organization's custom one is not found (the service resolves by tenant).
	router.Group("/api/v1/capabilities", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ToolsRead))
		// Before /{id}.
		r.GET("/categories", h.GetCategories, middleware.Require(permission.ToolsRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ToolsRead))

		r.POST("/", h.Create, middleware.Require(permission.ToolsWrite))
		r.PUT("/{id}", h.Update, middleware.Require(permission.ToolsWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ToolsDelete))
	}, tenantMiddlewares...)
}

// registerScanRoutes registers scan management endpoints.
// Scans bind asset groups with scanners/workflows and schedules.
func registerScanRoutes(
	router Router,
	h *handler.ScanHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	triggerRateLimiter *middleware.TriggerRateLimiter,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// /quick-scan and /scan-management removed — use /scans/quick and /scans/overview-stats

	// Scan routes - tenant from JWT token
	router.Group("/api/v1/scans", func(r Router) {
		// Stats endpoint (must be before /{id} to avoid matching)
		r.GET("/stats", h.GetStats, middleware.Require(permission.ScansRead))
		// Overview stats (consolidated from /scan-management/stats)
		r.GET("/overview-stats", h.GetOverviewStats, middleware.Require(permission.ScansRead))
		// License-aware rolling coverage status (RFC-007 Phase 4 observability)
		r.GET("/coverage", h.CoverageStatus, middleware.Require(permission.ScansRead))
		// Scans affected by the sensor opt-ins (research/25 D3 banner).
		r.GET("/sensor-opt-in-impact", h.SensorOptInImpact, middleware.Require(permission.ScansRead))
		// Next occurrences of a schedule (stateless; the wizard and the scan page)
		r.POST("/schedule-preview", h.PreviewSchedule, middleware.Require(permission.ScansRead))
		// What the organization may scan (passive only or not), for the wizard
		r.GET("/capabilities", h.GetCapabilities, middleware.Require(permission.ScansRead))
		// What a workflow scan would do, before it is saved or started
		r.POST("/workflow-preview", h.PreviewWorkflow, middleware.Require(permission.ScansWrite))
		// What a quick scan of the typed targets would do (read-only)
		if triggerRateLimiter != nil {
			r.POST("/quick/preview", h.PreviewQuickScan, middleware.RequireAll(permission.ScansWrite, permission.ScansExecute), triggerRateLimiter.QuickScanPreviewMiddleware())
		} else {
			r.POST("/quick/preview", h.PreviewQuickScan, middleware.RequireAll(permission.ScansWrite, permission.ScansExecute))
		}
		// Quick scan (consolidated from /quick-scan)
		if triggerRateLimiter != nil {
			r.POST("/quick", h.QuickScan, middleware.RequireAll(permission.ScansWrite, permission.ScansExecute), triggerRateLimiter.QuickScanMiddleware())
		} else {
			r.POST("/quick", h.QuickScan, middleware.RequireAll(permission.ScansWrite, permission.ScansExecute))
		}

		// Bulk operations (must be before /{id} to avoid matching)
		r.POST("/bulk/activate", h.BulkActivate, middleware.Require(permission.ScansWrite))
		r.POST("/bulk/pause", h.BulkPause, middleware.Require(permission.ScansWrite))
		r.POST("/bulk/disable", h.BulkDisable, middleware.Require(permission.ScansWrite))
		r.POST("/bulk/delete", h.BulkDelete, middleware.Require(permission.ScansDelete))

		// Import scan config (must be before /{id} to avoid matching)
		r.POST("/import", h.ImportConfig, middleware.Require(permission.ScansWrite))

		// Scan stage catalog: static platform data (must be before /{id})
		r.GET("/stages", h.ListStages, middleware.Require(permission.ScansRead))

		// Scan approval (RFC-073): the New Scan preview, a scan's approval
		// state, submission and emergency runs.
		if ah := h.Approvals(); ah != nil {
			r.POST("/approval-preview", ah.Preview, middleware.Require(permission.ScansWrite))
			r.GET("/{id}/approval", ah.ScanStatus, middleware.Require(permission.ScansRead))
			r.POST("/{id}/approval", ah.Submit, middleware.Require(permission.ScansWrite))
			if triggerRateLimiter != nil {
				r.POST("/{id}/emergency-run", ah.Emergency, middleware.RequireAll(permission.ScansApprove, permission.ScansExecute), requireStepUpSensitive(), triggerRateLimiter.ScanMiddleware())
			} else {
				r.POST("/{id}/emergency-run", ah.Emergency, middleware.RequireAll(permission.ScansApprove, permission.ScansExecute), requireStepUpSensitive())
			}
		}

		// Read operations
		r.GET("/", h.ListScans, middleware.Require(permission.ScansRead))
		// The same list as a FilterDocument (OR, nesting, long id lists); must be before /{id}
		r.POST("/search", h.SearchScans, middleware.Require(permission.ScansRead))
		r.GET("/{id}", h.GetScan, middleware.Require(permission.ScansRead))

		// Write operations
		r.POST("/", h.CreateScan, middleware.Require(permission.ScansWrite))
		r.PUT("/{id}", h.UpdateScan, middleware.Require(permission.ScansWrite))

		// Status operations
		r.POST("/{id}/activate", h.ActivateScan, middleware.Require(permission.ScansWrite))
		r.POST("/{id}/pause", h.PauseScan, middleware.Require(permission.ScansWrite))
		r.POST("/{id}/disable", h.DisableScan, middleware.Require(permission.ScansWrite))

		// Trigger scan execution - apply rate limiting
		if triggerRateLimiter != nil {
			r.POST("/{id}/trigger", h.TriggerScan, middleware.RequireAll(permission.ScansWrite, permission.ScansExecute), triggerRateLimiter.ScanMiddleware())
		} else {
			r.POST("/{id}/trigger", h.TriggerScan, middleware.RequireAll(permission.ScansWrite, permission.ScansExecute))
		}

		// Take ownership of a scan whose owner is missing or left: owners and
		// administrators only (an API key is never an admin), audited.
		r.POST("/{id}/take-ownership", h.TakeScanOwnership, middleware.RequireAdmin(), middleware.Require(permission.ScansWrite))

		// Clone scan
		r.POST("/{id}/clone", h.CloneScan, middleware.Require(permission.ScansWrite))
		// Save an unsaved quick scan as a configuration ("Save as scan", D10)
		r.POST("/{id}/save", h.SaveScan, middleware.Require(permission.ScansWrite))

		// Export scan config
		r.GET("/{id}/export", h.ExportConfig, middleware.Require(permission.ScansRead))

		// Scan runs sub-resource
		r.GET("/{id}/runs", h.ListScanRuns, middleware.Require(permission.ScansRead))
		r.GET("/{id}/runs/latest", h.GetLatestScanRun, middleware.Require(permission.ScansRead))
		r.GET("/{id}/runs/{runId}", h.GetScanRun, middleware.Require(permission.ScansRead))

		// Delete operations
		r.DELETE("/{id}", h.DeleteScan, middleware.Require(permission.ScansDelete))
	}, tenantMiddlewares...)
}

// registerScannerTemplateRoutes registers scanner template management endpoints.
// Scanner templates are custom templates for security tools (Nuclei, Semgrep, Betterleaks).
func registerScannerTemplateRoutes(
	router Router,
	h *handler.ScannerTemplateHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build tenant middleware chain from JWT token, gated by the scanner_templates module.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	// Scanner Template routes - tenant from JWT token
	router.Group("/api/v1/scanner-templates", func(r Router) {
		// Static endpoints (must be before /{id} to avoid route conflicts)
		r.POST("/validate", h.Validate, middleware.Require(permission.ScannerTemplatesRead))
		r.GET("/usage", h.GetUsage, middleware.Require(permission.ScannerTemplatesRead))
		// The tenant's public key for its sensors (public, not a secret).
		r.GET("/signing-key", h.GetSigningKey, middleware.Require(permission.ScannerTemplatesRead))

		// Read operations
		r.GET("/", h.List, middleware.Require(permission.ScannerTemplatesRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ScannerTemplatesRead))
		r.GET("/{id}/download", h.Download, middleware.Require(permission.ScannerTemplatesRead))

		// Write operations
		r.POST("/", h.Create, middleware.Require(permission.ScannerTemplatesWrite))
		r.PUT("/{id}", h.Update, middleware.Require(permission.ScannerTemplatesWrite))
		r.POST("/{id}/deprecate", h.Deprecate, middleware.Require(permission.ScannerTemplatesWrite))
		// Approving a version for sensors is a scope widening (RFC-040
		// §5.8, §11.5): the scope approvers, with step-up.
		r.POST("/{id}/approve", h.ApproveForSensors, middleware.Require(permission.ScopeApprove), requireStepUpSensitive())

		// Delete operations
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ScannerTemplatesDelete))
	}, tenantMiddlewares...)
}

// registerContentPackRoutes registers the content pack store
// (docs/rfcs/RFC-061-content-packs.md), gated by the scanner_templates
// module it supersedes. Uploading and revoking need scans:content:write and
// a recent sign-in: a pack is code that sensors run.
func registerContentPackRoutes(
	router Router,
	h *handler.ContentPackHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/content-packs", func(r Router) {
		// The tenant's public key for its sensors (public, not a secret).
		r.GET("/signing-key", h.SigningKey, middleware.Require(permission.ContentPacksRead))
		r.GET("/", h.List, middleware.Require(permission.ContentPacksRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ContentPacksRead))
		r.GET("/{id}/download", h.Download, middleware.Require(permission.ContentPacksRead))
		r.POST("/", h.Upload, middleware.Require(permission.ContentPacksWrite), requireStepUpSensitive())
		r.POST("/{id}/revoke", h.Revoke, middleware.Require(permission.ContentPacksWrite), requireStepUpSensitive())
	}, tenantMiddlewares...)
}

// registerWordlistRoutes registers an organization's own wordlists
// (docs/architecture/wordlists.md): DNS labels its subdomain enumeration
// jobs query. Reading needs scans:content:read, changing scans:content:write;
// the tenant comes from the token.
func registerWordlistRoutes(
	router Router,
	h *handler.WordlistHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/wordlists", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ContentPacksRead))
		// Before /{id} so chi does not read "preview" as an id.
		r.GET("/preview", h.Preview, middleware.Require(permission.ContentPacksRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ContentPacksRead))
		r.POST("/", h.Create, middleware.Require(permission.ContentPacksWrite))
		r.PATCH("/{id}", h.Update, middleware.Require(permission.ContentPacksWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ContentPacksWrite))
	}, tenantMiddlewares...)
}

// registerContentRuleRoutes registers an organization's own detection
// rules (docs/architecture/rule-packs.md): web fingerprint and
// sensitive-information rules evaluated on its ingested web content.
// Reading needs scans:content:read; changing and testing a rule
// scans:content:write (a test runs a draft on a pasted sample and stores
// nothing). The tenant comes from the token.
func registerContentRuleRoutes(
	router Router,
	h *handler.ContentRuleHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/content-rules", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ContentPacksRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ContentPacksRead))
		r.POST("/", h.Create, middleware.Require(permission.ContentPacksWrite))
		// Before /{id} so chi does not read "test" as an id.
		r.POST("/test", h.Test, middleware.Require(permission.ContentPacksWrite))
		r.PATCH("/{id}", h.Update, middleware.Require(permission.ContentPacksWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ContentPacksWrite))
	}, tenantMiddlewares...)
}

// registerPlatformContentPackRoutes registers the read-only view every
// organization has of the platform content packs and channels (RFC-061).
// The platform administrators manage them under /api/v1/admin/content-packs.
func registerPlatformContentPackRoutes(
	router Router,
	h *handler.PlatformContentPackHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	router.Group("/api/v1/platform-content-packs", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ContentPacksRead))
		r.GET("/channels", h.Channels, middleware.Require(permission.ContentPacksRead))
		r.GET("/signing-key", h.SigningKey, middleware.Require(permission.ContentPacksRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.ContentPacksRead))
	}, tenantMiddlewares...)
}

// registerContentSourceRoutes registers rule sources
// (docs/architecture/content-sources.md), gated by the template_sources
// module. Changes to what the platform fetches, the credential, the webhook
// and promotion need a recent sign-in: a source is code that sensors and CI
// run. Promote, reject and roll back need scans:sources:approve.
func registerContentSourceRoutes(
	router Router,
	h *handler.ContentSourceHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/content-sources", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.ContentSourcesRead))
		r.POST("/", h.Create, middleware.Require(permission.ContentSourcesWrite), requireStepUpSensitive())
		r.POST("/test", h.Test, middleware.Require(permission.ContentSourcesWrite), requireStepUpSensitive())
		r.GET("/{id}", h.Get, middleware.Require(permission.ContentSourcesRead))
		r.PUT("/{id}", h.Update, middleware.Require(permission.ContentSourcesWrite), requireStepUpSensitive())
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.ContentSourcesDelete), requireStepUpSensitive())
		r.PUT("/{id}/credential", h.SetCredential, middleware.Require(permission.ContentSourcesWrite), requireStepUpSensitive())
		r.DELETE("/{id}/credential", h.ClearCredential, middleware.Require(permission.ContentSourcesWrite))
		r.POST("/{id}/webhook", h.RotateWebhook, middleware.Require(permission.ContentSourcesWrite), requireStepUpSensitive())
		r.DELETE("/{id}/webhook", h.DisableWebhook, middleware.Require(permission.ContentSourcesWrite))
		r.POST("/{id}/sync", h.Sync, middleware.Require(permission.ContentSourcesWrite))
		r.POST("/{id}/test", h.TestExisting, middleware.Require(permission.ContentSourcesWrite), requireStepUpSensitive())
		r.GET("/{id}/snapshots", h.ListSnapshots, middleware.Require(permission.ContentSourcesRead))
		r.GET("/{id}/snapshots/{snapshot_id}", h.GetSnapshot, middleware.Require(permission.ContentSourcesRead))
		r.POST("/{id}/snapshots/{snapshot_id}/approve", h.Promote, middleware.Require(permission.ContentSourcesApprove), requireStepUpSensitive())
		r.POST("/{id}/snapshots/{snapshot_id}/reject", h.Reject, middleware.Require(permission.ContentSourcesApprove))
		r.POST("/{id}/rollback", h.Rollback, middleware.Require(permission.ContentSourcesApprove), requireStepUpSensitive())
	}, tenantMiddlewares...)
}

// Rule source webhook budgets: per client IP in front of the secret check,
// and per source URL. The service also caps accepted calls per source.
const (
	contentSourceWebhookPerIPPerSecond     = 5
	contentSourceWebhookPerIPBurst         = 50
	contentSourceWebhookPerSourcePerSecond = 1
	contentSourceWebhookPerSourceBurst     = 10
)

// registerContentSourceWebhookRoute registers the public rule source
// webhook. The URL names one source; its own secret (header) is the
// credential, compared in constant time; a call only queues a sync.
func registerContentSourceWebhookRoute(router Router, h *handler.ContentSourceHandler, log *logger.Logger) {
	perIP := middleware.NewTelemetryRateLimiter(contentSourceWebhookPerIPPerSecond, contentSourceWebhookPerIPBurst, time.Hour, log).
		MiddlewareKeyed(middleware.ClientIPKey, "Too many webhook calls")
	perSource := middleware.NewTelemetryRateLimiter(contentSourceWebhookPerSourcePerSecond, contentSourceWebhookPerSourceBurst, time.Hour, log).
		MiddlewareKeyed(func(r *http.Request) string { return "content-source:" + r.URL.Path }, "Too many webhook calls")
	router.POST("/hooks/content-sources/{id}", h.Webhook, perIP, perSource)
}

// registerSecretStoreRoutes registers secret store endpoints for template source authentication.
// These secrets are used for authenticating to external template sources (Git, S3, HTTP).
//
// IMPORTANT: This is different from /api/v1/credentials which handles credential LEAKS (exposed passwords).
// - /api/v1/secret-store: Authentication secrets for template sources (Git tokens, AWS keys, etc.)
// - /api/v1/credentials: Leaked credentials found during scans (credential exposure management)
func registerSecretStoreRoutes(
	router Router,
	h *handler.SecretStoreHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Secret store routes - tenant from JWT token
	// Path: /api/v1/secret-store (NOT /api/v1/credentials which is for credential leaks)
	router.Group("/api/v1/secret-store", func(r Router) {
		// Read operations
		r.GET("/", h.List, middleware.Require(permission.SecretStoreRead))
		r.GET("/{id}", h.Get, middleware.Require(permission.SecretStoreRead))

		// Write operations. A stored secret authenticates the organization
		// to an outside system (Git tokens, cloud keys), so every change
		// needs a fresh step-up: a stolen session cannot plant, swap or
		// remove one.
		r.POST("/", h.Create, middleware.Require(permission.SecretStoreWrite), middleware.RequireAdmin(), requireStepUpSensitive(), requireCredentialFactor())
		r.PUT("/{id}", h.Update, middleware.Require(permission.SecretStoreWrite), middleware.RequireAdmin(), requireStepUpSensitive(), requireCredentialFactor())
		r.POST("/{id}/rotate", h.Rotate, middleware.Require(permission.SecretStoreWrite), middleware.RequireAdmin(), requireStepUpSensitive(), requireCredentialFactor())

		// Delete operations
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.SecretStoreDelete), middleware.RequireAdmin(), requireStepUpSensitive())
	}, tenantMiddlewares...)
}

// registerSuppressionRoutes registers suppression rule management endpoints.
// Suppression rules are platform-controlled rules to suppress false positives.
// Unlike in-code ignore files (.semgrepignore, .betterleaksignore), these rules:
// - Are managed centrally from the platform
// - Require approval workflow (pending -> approved/rejected)
// - Have audit trail for compliance
// - Can be time-limited with expiration
func registerSuppressionRoutes(
	router Router,
	h *handler.SuppressionHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
) {
	// Build tenant middleware chain from JWT token.
	// Append the module gate after tenant extraction so it can read the tenant.
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Suppression rules routes - tenant from JWT token
	router.Group("/api/v1/suppressions", func(r Router) {
		// Active rules for sensors (must be before /{id} to avoid route conflicts)
		r.GET("/active", h.ListActiveRules, middleware.Require(permission.SuppressionsRead))

		// Read operations
		r.GET("/", h.ListRules, middleware.Require(permission.SuppressionsRead))
		r.GET("/{id}", h.GetRule, middleware.Require(permission.SuppressionsRead))

		// Write operations
		r.POST("/", h.CreateRule, middleware.Require(permission.SuppressionsWrite))
		r.PUT("/{id}", h.UpdateRule, middleware.Require(permission.SuppressionsWrite))

		// Approval workflow (requires separate approve permission)
		r.POST("/{id}/approve", h.ApproveRule, middleware.Require(permission.SuppressionsApprove))
		r.POST("/{id}/reject", h.RejectRule, middleware.Require(permission.SuppressionsApprove))
		// Clearing the review flag of a rule given an end it did not have is
		// an approver's decision, gated like the approval.
		r.POST("/{id}/reviewed", h.MarkReviewed, middleware.Require(permission.SuppressionsApprove))
		// What an approval would close: an organization-wide count of open
		// findings, so it is gated like the approval.
		r.GET("/{id}/preview", h.PreviewRule, middleware.Require(permission.SuppressionsApprove))

		// Delete operations
		r.DELETE("/{id}", h.DeleteRule, middleware.Require(permission.SuppressionsDelete))
	}, tenantMiddlewares...)
}

// registerWorkflowRoutes registers workflow automation endpoints.
// Workflows orchestrate security automation actions like notifications, ticket creation, and assignments.
func registerWorkflowRoutes(
	router Router,
	h *handler.WorkflowHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	// Build tenant middleware chain from JWT token; gate after tenant extraction.
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	// Workflow routes - tenant from JWT token
	router.Group("/api/v1/workflows", func(r Router) {
		// Read operations
		r.GET("/", h.ListWorkflows, middleware.Require(permission.AutomationsRead))
		// The trigger, action and notification types the engine runs.
		r.GET("/catalog", h.GetCatalog, middleware.Require(permission.AutomationsRead))
		r.GET("/{id}", h.GetWorkflow, middleware.Require(permission.AutomationsRead))

		// Write operations
		r.POST("/", h.CreateWorkflow, middleware.Require(permission.AutomationsWrite))
		r.PUT("/{id}", h.UpdateWorkflow, middleware.Require(permission.AutomationsWrite))

		// Delete operations
		r.DELETE("/{id}", h.DeleteWorkflow, middleware.Require(permission.AutomationsPublish))

		// Graph update (atomic replacement of all nodes and edges)
		r.PUT("/{id}/graph", h.UpdateWorkflowGraph, middleware.Require(permission.AutomationsWrite))

		// Workflow nodes management
		r.POST("/{id}/nodes", h.AddNode, middleware.Require(permission.AutomationsWrite))
		r.PUT("/{id}/nodes/{nodeId}", h.UpdateNode, middleware.Require(permission.AutomationsWrite))
		r.DELETE("/{id}/nodes/{nodeId}", h.DeleteNode, middleware.Require(permission.AutomationsWrite))

		// Workflow edges management
		r.POST("/{id}/edges", h.AddEdge, middleware.Require(permission.AutomationsWrite))
		r.DELETE("/{id}/edges/{edgeId}", h.DeleteEdge, middleware.Require(permission.AutomationsWrite))

		// Workflow runs (executions)
		r.POST("/{id}/runs", h.TriggerWorkflow, middleware.Require(permission.AutomationsWrite))

		// Versions and mode: publishing makes the draft a version and the
		// automation live; simulate is one call back.
		r.GET("/{id}/versions", h.ListVersions, middleware.Require(permission.AutomationsRead))
		r.GET("/{id}/versions/{version_id}", h.GetVersion, middleware.Require(permission.AutomationsRead))
		// Going live is gated by the rule's risk (step-up, second approver).
		r.POST("/{id}/publish", h.Publish, middleware.Require(permission.AutomationsPublish))
		r.POST("/{id}/versions/{version_id}/approve", h.ApproveVersion, middleware.Require(permission.AutomationsPublish))
		r.POST("/{id}/versions/{version_id}/rollback", h.Rollback, middleware.Require(permission.AutomationsPublish))
		r.PUT("/{id}/mode", h.SetMode, middleware.Require(permission.AutomationsPublish))
		// Per-step trace summed over runs the caller may see.
		r.GET("/{id}/trace", h.GetTrace, middleware.Require(permission.AutomationsRead))
		// Preview (in the caller's scope, nothing stored) and validate a draft.
		r.POST("/{id}/preview", h.Preview, middleware.Require(permission.AutomationsWrite))
		r.POST("/{id}/verify", h.Validate, middleware.Require(permission.AutomationsWrite))
	}, tenantMiddlewares...)

	// Workflow Run routes - direct access
	router.Group("/api/v1/workflow-runs", func(r Router) {
		// Read operations
		r.GET("/", h.ListRuns, middleware.Require(permission.AutomationsRead))
		r.GET("/{id}", h.GetRun, middleware.Require(permission.AutomationsRead))

		// Write operations
		r.POST("/{id}/cancel", h.CancelRun, middleware.Require(permission.AutomationsWrite))
		// A run paused at its change cap continues only on a publisher's word.
		r.POST("/{id}/approve", h.ResumeRun, middleware.Require(permission.AutomationsPublish))
	}, tenantMiddlewares...)
}
