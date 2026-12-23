package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/jira"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// Replacing the ticket route table is refused before the handler runs: 403
// STEP_UP_REQUIRED for a session without the sign-in the organization asks
// for, 403 STEP_UP_UNAVAILABLE for an API key whatever the organization asks.
func TestTicketRoutes_SaveGate(t *testing.T) {
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil

	const signedInLongAgo, apiKey = "session", "api key"
	for _, c := range []struct {
		name, caller  string
		orgAsks       bool
		code, message string
	}{
		{"old sign-in, the organization asks", signedInLongAgo, true, "STEP_UP_REQUIRED", "Confirm your identity to continue"},
		{"API key, the organization asks", apiKey, true, "STEP_UP_UNAVAILABLE", "This action needs a signed-in user session that can re-authenticate"},
		{"API key, the organization does not ask", apiKey, false, "STEP_UP_UNAVAILABLE", "This action needs a signed-in user session that can re-authenticate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			withStepUpChecker(t, steppedUpAt(time.Now().Add(-24*time.Hour)))
			if c.orgAsks {
				stepUpPolicies = askSensitive{}
			}
			auth := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					ctx := context.WithValue(r.Context(), middleware.IsAdminKey, false)
					ctx = context.WithValue(ctx, middleware.UserIDKey, "u1")
					ctx = context.WithValue(ctx, middleware.TenantIDKey, shared.NewID().String())
					ctx = context.WithValue(ctx, middleware.PermissionsKey, []string{permission.IntegrationsManage.String()})
					if c.caller == apiKey {
						ctx = context.WithValue(ctx, middleware.APIKeyIDKey, "k1")
					} else {
						ctx = context.WithValue(ctx, middleware.SessionIDKey, "s1")
					}
					next.ServeHTTP(w, r.WithContext(ctx))
				})
			}
			log := logger.NewNop()
			tm := handler.NewTicketMappingHandler(nil, nil, log)
			tm.SetTicketRoutes(jira.NewRouteService(nil, nil, nil, nil))
			router := infrahttp.NewChiRouter()
			registerIntegrationRoutes(router, handler.NewIntegrationHandler(nil, validator.New(), log), nil, nil, auth, nil,
				func(next http.Handler) http.Handler { return next }, nil, nil, tm, nil)
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/api/v1/integrations/ticket-routes", strings.NewReader(`{"revision":0,"routes":[]}`))
			router.(interface{ Handler() http.Handler }).Handler().ServeHTTP(rec, req)
			var got struct{ Code, Message string }
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("%d %s: %v", rec.Code, rec.Body, err)
			}
			if rec.Code != http.StatusForbidden || got.Code != c.code || got.Message != c.message {
				t.Errorf("= %d %s %q, want 403 %s %q", rec.Code, got.Code, got.Message, c.code, c.message)
			}
		})
	}
}
