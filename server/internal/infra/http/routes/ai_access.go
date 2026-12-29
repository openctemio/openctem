package routes

import (
	"net/http"
	"strings"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// aiAccess answers who can use AI, set at the start of Register. Nil: nobody.
var aiAccess handler.AIAccessGate //nolint:gochecknoglobals // set once during init

// requireAI lets only people on the organization's list of who can use AI
// through (docs/specs/ai-access-list.md). It stands beside the permission checks
// of a route, which owners and administrators pass, and replaces none of them.
func requireAI(need aiaccess.Level) Middleware { return handler.RequireAIAccess(aiAccess, need) }

// requireAIToAsk is requireAI on the requests of the assistant that ask the AI.
// Reading, deleting and stopping one's own conversations stays open to who has
// lost AI. In the chain, so that it is asked again while an answer is written.
func requireAIToAsk() Middleware {
	gate := requireAI(aiaccess.Use)
	return func(next http.Handler) http.Handler {
		gated := gate(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && !strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/cancel") {
				gated.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// registerAIAccessRoutes wires the list of who can use AI. Who holds
// ai_access:manage reads and changes it, on it or not (what they may give is
// checked where it is written); every member reads whether they are on it.
func registerAIAccessRoutes(router Router, h *handler.AIAccessHandler, authMiddleware, userSyncMiddleware Middleware) {
	if h == nil {
		return
	}
	tenant := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	manage := middleware.Require(permission.AIAccessManage)
	router.Group("/api/v1/organization/settings/ai/access", func(r Router) {
		r.GET("/", h.List, manage)
		r.GET("/candidates", h.Candidates, manage)
		r.GET("/recent-users", h.RecentUsers, manage)
		r.GET("/not-listed", h.NotListed, manage)
		r.PATCH("/", h.Change, manage, requireStepUpSensitive())
	}, tenant...)
	router.Group("/api/v1/me/ai-access", func(r Router) {
		r.GET("/", h.Own)
	}, tenant...)
}
