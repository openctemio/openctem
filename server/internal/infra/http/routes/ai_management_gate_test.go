package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// gateRouter registers the checks of a route in front of a handler that answers
// 204, so a test asks only who passes them.
type gateRouter struct{ infrahttp.Router }

func passed(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }

func (g gateRouter) GET(p string, _ http.HandlerFunc, m ...Middleware) {
	g.Router.GET(p, passed, m...)
}
func (g gateRouter) POST(p string, _ http.HandlerFunc, m ...Middleware) {
	g.Router.POST(p, passed, m...)
}
func (g gateRouter) PUT(p string, _ http.HandlerFunc, m ...Middleware) {
	g.Router.PUT(p, passed, m...)
}
func (g gateRouter) PATCH(p string, _ http.HandlerFunc, m ...Middleware) {
	g.Router.PATCH(p, passed, m...)
}
func (g gateRouter) DELETE(p string, _ http.HandlerFunc, m ...Middleware) {
	g.Router.DELETE(p, passed, m...)
}
func (g gateRouter) Group(p string, fn func(infrahttp.Router), m ...Middleware) {
	g.Router.Group(p, func(r infrahttp.Router) { fn(gateRouter{r}) }, m...)
}

// aiManagementRoutes says who passes the checks of every route that manages AI,
// besides owners and administrators. "" is nobody else. What a caller who passes
// may do with a setting is the service's (TestTightenOnly).
var aiManagementRoutes = map[string]string{
	"GET /api/v1/organization/settings/ai":                              "ai_settings:read",
	"PUT /api/v1/organization/settings/ai":                              "",
	"POST /api/v1/organization/settings/ai/test":                        "",
	"GET /api/v1/organization/settings/ai/auto-triage":                  "ai_settings:read ai_settings:limit",
	"PUT /api/v1/organization/settings/ai/auto-triage":                  "ai_settings:limit",
	"GET /api/v1/organization/settings/ai/use-cases":                    "settings:read ai_settings:read ai_settings:limit",
	"PUT /api/v1/organization/settings/ai/use-cases/{use_case}":         "ai_settings:limit",
	"GET /api/v1/organization/settings/ai/autonomy":                     "settings:read ai_settings:read ai_settings:limit",
	"PUT /api/v1/organization/settings/ai/autonomy":                     "ai_settings:limit",
	"GET /api/v1/organization/settings/ai/assistant":                    "settings:read ai_settings:read ai_settings:limit",
	"PUT /api/v1/organization/settings/ai/assistant":                    "ai_settings:limit",
	"GET /api/v1/organization/settings/ai/queue":                        "ai_settings:read ai_settings:limit",
	"PUT /api/v1/organization/settings/ai/queue":                        "ai_settings:limit",
	"GET /api/v1/organization/settings/ai/masking":                      "ai_settings:read",
	"PUT /api/v1/organization/settings/ai/masking":                      "",
	"POST /api/v1/organization/settings/ai/masking/preview":             "",
	"POST /api/v1/organization/settings/ai/masking/real-data":           "",
	"DELETE /api/v1/organization/settings/ai/masking/real-data":         "ai_settings:limit",
	"POST /api/v1/organization/settings/ai/masking/real-data/secrets":   "",
	"DELETE /api/v1/organization/settings/ai/masking/real-data/secrets": "ai_settings:limit",
	"POST /api/v1/organization/settings/ai/masking/evidence":            "",
	"DELETE /api/v1/organization/settings/ai/masking/evidence":          "ai_settings:limit",
	"GET /api/v1/organization/settings/ai/access":                       "ai_access:manage",
	"PATCH /api/v1/organization/settings/ai/access":                     "ai_access:manage",
	"GET /api/v1/organization/settings/ai/access/candidates":            "ai_access:manage",
	"GET /api/v1/organization/settings/ai/access/recent-users":          "ai_access:manage",
	"GET /api/v1/organization/settings/ai/access/not-listed":            "ai_access:manage",
	"GET /api/v1/mcp-access/settings":                                   "ai_settings:read",
	"PUT /api/v1/mcp-access/settings":                                   "",
	"POST /api/v1/mcp-access/settings/finding-details":                  "",
	"DELETE /api/v1/mcp-access/settings/finding-details":                "ai_settings:limit",
	"GET /api/v1/mcp-access/acts":                                       "ai_settings:read",
	"PUT /api/v1/mcp-access/acts":                                       "",
	"GET /api/v1/mcp-access/clients":                                    "ai_settings:read",
	"POST /api/v1/mcp-access/clients":                                   "",
	"DELETE /api/v1/mcp-access/clients/{id}":                            "",
	"GET /api/v1/mcp-access/requests":                                   "",
	"POST /api/v1/mcp-access/requests/{id}/approve":                     "",
	"POST /api/v1/mcp-access/requests/{id}/deny":                        "",
	"GET /api/v1/mcp-access/connections":                                "ai_connections:manage",
	"DELETE /api/v1/mcp-access/connections/{id}":                        "ai_connections:manage",
	"POST /api/v1/mcp-access/connections/{id}/scoped":                   "ai_connections:manage",
	"POST /api/v1/mcp-access/connections/{id}/without-details":          "ai_connections:manage",
}

// ownAIRoutes are of the caller's own connections, or readable for every member.
var ownAIRoutes = []string{
	"/api/v1/mcp-access/my-", "/api/v1/mcp-access/status", "/api/v1/mcp-access/confirmations/",
}

func TestAIManagement_WhoPassesEveryRoute(t *testing.T) {
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil
	withStepUpChecker(t, steppedUpAt(time.Now()))

	// An administrator passes by the role, also with a set of permissions from
	// before the upgrade that brought these four.
	const administrator = "administrator"
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			who := r.Header.Get("X-Holds")
			ctx := context.WithValue(r.Context(), middleware.IsAdminKey, who == administrator)
			ctx = context.WithValue(ctx, middleware.UserIDKey, "u1")
			ctx = context.WithValue(ctx, middleware.SessionIDKey, "s1")
			ctx = context.WithValue(ctx, middleware.TenantIDKey, shared.NewID().String())
			ctx = context.WithValue(ctx, middleware.PermissionsKey, strings.Fields(who))
			ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, strings.Fields(who))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	router := gateRouter{infrahttp.NewChiRouter()}
	registerAISettingsRoutes(router, &handler.AISettingsHandler{}, &handler.AIMaskingHandler{}, auth, nil)
	registerAITriageRoutes(router, &handler.AITriageHandler{}, auth, nil, func(next http.Handler) http.Handler { return next })
	registerAIAccessRoutes(router, &handler.AIAccessHandler{}, auth, nil)
	registerMCPSettingsRoutes(router, &handler.MCPSettingsHandler{}, auth, nil)
	registerMCPConnectionRoutes(router, &handler.MCPConnectionsHandler{}, auth, nil)
	registerMCPClientRoutes(router, &handler.MCPClientsHandler{}, auth, nil)

	// What a role can hold of settings, people, AI and knowledge, one at a time.
	holds := []string{
		administrator, "",
		"settings:read", "settings:read settings:write", "team:members:read", "ai_triage:read", "ai_triage:trigger", "ai_knowledge:manage",
		string(permission.AISettingsRead), string(permission.AISettingsLimit), string(permission.AIAccessManage), string(permission.AIConnectionsManage),
	}
	call := func(method, path, who string) int {
		url := strings.NewReplacer("{id}", shared.NewID().String(), "{use_case}", "triage").Replace(path)
		req := httptest.NewRequestWithContext(context.Background(), method, url, nil)
		req.Header.Set("X-Holds", who)
		rec := httptest.NewRecorder()
		router.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	seen := map[string]bool{}
	err := router.Walk(func(method, path string, _ http.Handler) error {
		if !strings.HasPrefix(path, "/api/v1/organization/settings/ai") && !strings.HasPrefix(path, "/api/v1/mcp-access") {
			return nil
		}
		route := method + " " + strings.TrimSuffix(path, "/")
		allowed, known := aiManagementRoutes[route]
		if !known {
			own := slices.ContainsFunc(ownAIRoutes, func(p string) bool { return strings.HasPrefix(path, p) })
			require.True(t, own, "%s: who may call it? Add it to aiManagementRoutes", route)
			return nil
		}
		seen[route] = true
		for _, who := range holds {
			want := http.StatusForbidden
			if who == administrator || slices.ContainsFunc(strings.Fields(who), func(p string) bool {
				return slices.Contains(strings.Fields(allowed), p)
			}) {
				want = http.StatusNoContent
			}
			require.Equal(t, want, call(method, path, who), "%s as %q", route, who)
		}
		return nil
	})
	require.NoError(t, err)
	for route := range aiManagementRoutes {
		require.True(t, seen[route], "%s is no route any more", route)
	}
}
