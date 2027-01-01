package routes

import (
	"net/http"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// MCPDiscovery is the OAuth discovery of the MCP endpoint (RFC-062 §4): the
// public endpoints and the Protected Resource Metadata handler. nil (no
// public URL configured) leaves the endpoint without discovery: it still
// accepts `oct_` keys, and a 401 carries no challenge.
type MCPDiscovery struct {
	Endpoints mcpoauth.Endpoints
	Metadata  *handler.MCPResourceMetadataHandler
	// AllowedOrigins are the browser origins besides the public origin that
	// may call the endpoint (CORS_ALLOWED_ORIGINS).
	AllowedOrigins []string
}

// registerMCPRoutes mounts the read-only Model Context Protocol endpoint and
// its Protected Resource Metadata. The endpoint is authenticated ONLY by a
// tenant-scoped `oct_` API key (apiKeyAuth) — never the browser JWT chain —
// because an MCP client presents a bearer token. The tenant is bound by that
// middleware and every tool is confined to it. See mcpMiddlewares for the
// order.
func registerMCPRoutes(router Router, h *handler.MCPHandler, rateLimit, apiKeyAuth Middleware, d *MCPDiscovery) {
	router.POST("/api/v1/mcp", h.ServeHTTP, mcpMiddlewares(rateLimit, apiKeyAuth, d)...)
	// Each organization's own address: the same endpoint, bound to it.
	router.POST("/api/v1/mcp/o/{key}", h.ServeHTTP, mcpOwnMiddlewares(rateLimit, apiKeyAuth, d, h.KeyAtOtherAddress)...)
	if d == nil || d.Metadata == nil {
		return
	}
	// RFC 9728 §3.1: the metadata of resource https://host/api/v1/mcp is at
	// /.well-known/oauth-protected-resource/api/v1/mcp; clients that cannot
	// derive it try the root. Both describe the one MCP resource. Public
	// documents, rate limited per IP. Literal paths: the route tests read
	// them from this file (mcpoauth.MCPPath, ProtectedResourceMetadataPath).
	pub := []Middleware{}
	if rateLimit != nil {
		pub = append(pub, rateLimit)
	}
	router.GET("/.well-known/oauth-protected-resource/api/v1/mcp", d.Metadata.Serve, pub...)
	router.GET("/.well-known/oauth-protected-resource", d.Metadata.Serve, pub...)
	router.GET("/.well-known/oauth-protected-resource/api/v1/mcp/o/{key}", d.Metadata.ServeOwn, pub...)
}

// mcpOwnMiddlewares is the chain of an organization's own address:
// [body limit, Origin guard, address and its 401 challenge, rateLimit,
// apiKeyAuth, credential of that organization, IP allowlist, who can use AI].
func mcpOwnMiddlewares(rateLimit, apiKeyAuth Middleware, d *MCPDiscovery, refused func(*http.Request)) []Middleware {
	var endpoints *mcpoauth.Endpoints
	mws := []Middleware{middleware.BodyLimit(mcpMaxBodyBytes)}
	if d != nil {
		origins := append([]string{d.Endpoints.Origin()}, d.AllowedOrigins...)
		mws = append(mws, middleware.MCPOriginGuard(origins))
		endpoints = &d.Endpoints
	}
	mws = append(mws, middleware.MCPOwnAddress(endpoints))
	if rateLimit != nil {
		mws = append(mws, rateLimit)
	}
	mws = append(mws, apiKeyAuth, middleware.MCPOwnOrganization(refused))
	if ipAllowlistMiddleware != nil {
		mws = append(mws, ipAllowlistMiddleware)
	}
	return append(mws, requireAI(aiaccess.Use))
}

// mcpMaxBodyBytes is the largest call the MCP endpoint reads, whatever the
// server's own limit (SERVER_MAX_BODY_SIZE) is.
const mcpMaxBodyBytes = 1 << 20

// mcpMiddlewares is the MCP chain:
// [body limit, Origin guard, 401 challenge, rateLimit, apiKeyAuth, IP allowlist, who can use AI].
//
// The Origin guard runs first: a browser page on a foreign origin is refused
// before anything else (DNS rebinding, MCP Streamable HTTP §Security). The
// challenge wraps the rest so every 401 tells the client where the Protected
// Resource Metadata is. A per-IP rate limiter runs before auth so an
// unauthenticated junk-token flood can't drive the key lookups.
//
// The organization IP allowlist binds both MCP credentials (an `oct_` key and
// an OAuth access token) exactly as the REST API binds a session or key
// (buildBaseMiddlewares): a credential leaked outside the organization's
// network must not keep reading findings, assets and pentest data through
// MCP after REST refuses it (23b S-H2). It runs after apiKeyAuth, which puts
// the credential's tenant and user in the context, and reads the client IP through
// pkg/httpsec (trusted-proxy aware), never a raw header. nil (tests without a
// tenant repository) leaves it out, as on every other chain.
//
// Last, the person behind the credential must be able to use AI: the endpoint
// exists for AI applications. The connection stays, and works once they can.
func mcpMiddlewares(rateLimit, apiKeyAuth Middleware, d *MCPDiscovery) []Middleware {
	mws := make([]Middleware, 0, 7)
	mws = append(mws, middleware.BodyLimit(mcpMaxBodyBytes))
	if d != nil {
		origins := append([]string{d.Endpoints.Origin()}, d.AllowedOrigins...)
		mws = append(mws, middleware.MCPOriginGuard(origins), middleware.MCPChallenge(d.Endpoints))
	}
	if rateLimit != nil {
		mws = append(mws, rateLimit)
	}
	mws = append(mws, apiKeyAuth)
	if ipAllowlistMiddleware != nil {
		mws = append(mws, ipAllowlistMiddleware)
	}
	return append(mws, requireAI(aiaccess.Use))
}
