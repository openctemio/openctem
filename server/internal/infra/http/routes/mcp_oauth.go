package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerMCPOAuthRoutes mounts the authorization server of the MCP endpoint
// (RFC-062):
//
//   - public, rate limited per IP: the RFC 8414 metadata, the authorization
//     endpoint (a browser navigation that ends on the consent page), the
//     token and revocation endpoints (public clients, PKCE);
//   - the consent API the web consent page calls, on the token-tenant chain:
//     a signed-in session in its current organization. API keys are refused
//     on /api/v1/oauth (APIKeyRouteDenied) and an MCP access token is not a
//     session.
func registerMCPOAuthRoutes(router Router, h *handler.MCPOAuthHandler, rateLimit, authMiddleware, userSyncMiddleware Middleware) {
	pub := []Middleware{}
	if rateLimit != nil {
		pub = append(pub, rateLimit)
	}
	router.GET("/.well-known/oauth-authorization-server", h.ServerMetadata, pub...)
	router.GET("/oauth/authorize", h.Authorize, pub...)
	router.POST("/oauth/token", h.Token, pub...)
	router.POST("/oauth/revoke", h.Revoke, pub...)
	// RFC 8628 device authorization endpoint: a terminal without a browser
	// asks for a device code and a user code; rate limited like the token
	// endpoint it then polls.
	router.POST("/oauth/device_authorization", h.DeviceAuthorization, pub...)

	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)

	// Entering a terminal's user code: any member, for themselves, in the
	// session's organization (the consent that follows grants no more than
	// they hold). Attempts are limited per address and per person.
	userCodeLimiter := newAuthRateLimiter("mcp-user-code").UserCodeMiddleware()
	router.Group("/api/v1/oauth/device", func(r Router) {
		r.POST("/", h.EnterDeviceCode, userCodeLimiter)
	}, tenantMiddlewares...)

	router.Group("/api/v1/oauth/requests", func(r Router) {
		// Any member may connect an application for themselves: the grant
		// never exceeds what they hold, so no permission gate applies.
		// Approving is a sensitive action: an API key or an MCP token can
		// never approve, and re-verification is asked when the organization
		// requires it (a full-data grant always asks: the critical tier, in
		// the service).
		r.GET("/{id}", h.GetConsentRequest)
		r.POST("/{id}/approve", h.ApproveConsent, requireStepUpSensitive())
		r.POST("/{id}/deny", h.DenyConsent)
		// Blocked application: the member asks an administrator, or a
		// caller who may change the policy approves the publisher here.
		r.POST("/{id}/access-request", h.RequestPublisherAccess)
		r.POST("/{id}/allow-publisher", h.AllowPublisher, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin(), requireStepUpSensitive())
	}, tenantMiddlewares...)
}

// registerMCPSettingsRoutes mounts the organization MCP policy (RFC-062 §8).
// Changing it needs a recent sign-in, like the other security settings; API
// keys are refused here (APIKeyRouteDenied).
func registerMCPSettingsRoutes(router Router, h *handler.MCPSettingsHandler, authMiddleware, userSyncMiddleware Middleware) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/mcp-access/settings", func(r Router) {
		r.GET("/", h.Get, middleware.Require(permission.SettingsRead), middleware.RequireAdmin())
		r.PUT("/", h.Update, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin(), requireStepUpSensitive())
		// Lets data leave: a fresh second factor whatever the policy says.
		r.POST("/finding-details", h.AllowFindingDetails, middleware.RequireAdmin(), middleware.Require(permission.SettingsWrite), requireStepUp())
		r.DELETE("/finding-details", h.StopFindingDetails, middleware.RequireAdmin(), middleware.Require(permission.SettingsWrite))
	}, tenantMiddlewares...)
	// When AI has to ask (docs/specs/ai-acts.md).
	router.Group("/api/v1/mcp-access/acts", func(r Router) {
		r.GET("/", h.GetActs, middleware.Require(permission.SettingsRead), middleware.RequireAdmin())
		r.PUT("/", h.UpdateActs, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin(), requireStepUpSensitive())
	}, tenantMiddlewares...)
	// Which steps work, for every member: on or off only.
	router.Group("/api/v1/mcp-access/status", func(r Router) {
		r.GET("/", h.Status)
	}, tenantMiddlewares...)
}

// registerMCPConnectionRoutes mounts the connected applications of RFC-062
// §12: everyone sees and ends their own connections; owners and
// administrators see and end every connection of the organization. API keys
// are refused (APIKeyRouteDenied: /api/v1/mcp-access).
func registerMCPConnectionRoutes(router Router, h *handler.MCPConnectionsHandler, authMiddleware, userSyncMiddleware Middleware) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/mcp-access/my-connections", func(r Router) {
		r.GET("/", h.ListMine)
		r.DELETE("/{id}", h.RevokeMine)
		r.POST("/{id}/scoped", h.ScopeMine)
		r.POST("/{id}/read-as-me", h.WidenMine, requireStepUpSensitive())
		r.POST("/{id}/without-details", h.StopMyDetails)
		r.POST("/{id}/ask-first", h.AskFirstMine)
		// Allowing it not to ask is part of what approving the connection
		// allows, and asks for the same re-authentication.
		r.DELETE("/{id}/ask-first", h.AskNoMoreMine, requireStepUpSensitive())
	}, tenantMiddlewares...)
	// What an application the caller connects would read: own figures only.
	router.Group("/api/v1/mcp-access/my-reach", func(r Router) {
		r.GET("/", h.MyReach)
	}, tenantMiddlewares...)
	router.Group("/api/v1/mcp-access/connections", func(r Router) {
		r.GET("/", h.ListAll, middleware.RequireAdmin())
		r.DELETE("/{id}", h.RevokeAny, middleware.RequireAdmin())
		r.POST("/{id}/scoped", h.ScopeAny, middleware.RequireAdmin())
		r.POST("/{id}/without-details", h.StopAnyDetails, middleware.RequireAdmin())
	}, tenantMiddlewares...)
	// Write-action confirmations (RFC-062 §10): the person the connection
	// belongs to, in their browser session.
	router.Group("/api/v1/mcp-access/confirmations", func(r Router) {
		r.GET("/{id}", h.GetConfirmation)
		r.POST("/{id}/approve", h.ApproveConfirmation)
		r.POST("/{id}/deny", h.DenyConfirmation)
	}, tenantMiddlewares...)
}

// registerAIAgentWorkRoutes mounts the work people give to the AI agents they
// connected (docs/specs/agent-work.md). Only a person in a browser session:
// API keys and MCP tokens are refused (APIKeyRouteDenied, and the handler). With
// AI triage off nothing more is given; what was given can be read and stopped.
func registerAIAgentWorkRoutes(router Router, h *handler.AIAgentWorkHandler, authMiddleware, userSyncMiddleware, moduleGate Middleware) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/mcp-access/my-agents", func(r Router) {
		r.GET("/", h.MyAIAgents)
		r.PUT("/{client_ref}/kinds", h.SetKinds, requireStepUpSensitive())
	}, tenantMiddlewares...)
	give := middleware.RequireAll(permission.FindingsRead, permission.AITriageTrigger, permission.AIWorkTake)
	router.Group("/api/v1/agent-work", func(r Router) {
		r.POST("/", h.Give, give, requireAI(aiaccess.Use))
	}, append(tenantMiddlewares, moduleGate)...)
	// Taking it back needs no more than the right to see findings: the giver,
	// who may have lost the others, or an administrator. It is not of the module:
	// work can be stopped while AI triage is off.
	router.POST("/api/v1/mcp-access/work-items/{id}/cancel", h.Stop, append(tenantMiddlewares, middleware.Require(permission.FindingsRead))...)
	router.GET("/api/v1/findings/{id}/agent-work", h.OfFinding, append(tenantMiddlewares, middleware.Require(permission.FindingsRead))...)
}

// registerMCPSkillRoutes mounts the skills for AI applications as a file. Any
// member may read it: it is part of the server, the same for everybody.
func registerMCPSkillRoutes(router Router, h *handler.MCPSkillsHandler, authMiddleware, userSyncMiddleware Middleware) {
	router.Group("/api/v1/mcp-access/skills", func(r Router) {
		r.GET("/", h.Download)
	}, buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)...)
}

// registerMCPClientRoutes mounts client registration (RFC-062 §5): the
// organization's own clients (settings permissions, step-up for changes)
// and RFC 7591 dynamic registration, which answers only when the operator
// enabled it and is rate limited like account registration.
func registerMCPClientRoutes(router Router, h *handler.MCPClientsHandler, authMiddleware, userSyncMiddleware Middleware) {
	tenantMiddlewares := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	router.Group("/api/v1/mcp-access/clients", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.SettingsRead), middleware.RequireAdmin())
		r.POST("/", h.Create, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin(), requireStepUpSensitive())
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin(), requireStepUpSensitive())
	}, tenantMiddlewares...)
	// Members' requests to approve a publisher: approving loosens the
	// policy (step-up); declining does not.
	router.Group("/api/v1/mcp-access/requests", func(r Router) {
		r.GET("/", h.ListAccessRequests, middleware.Require(permission.SettingsRead), middleware.RequireAdmin())
		r.POST("/{id}/approve", h.ApproveAccessRequest, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin(), requireStepUpSensitive())
		r.POST("/{id}/deny", h.DenyAccessRequest, middleware.Require(permission.SettingsWrite), middleware.RequireAdmin())
	}, tenantMiddlewares...)
	router.POST("/oauth/register", h.Register, newAuthRateLimiter("mcp-register").RegisterMiddleware())
}
