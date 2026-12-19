package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/jwt"
)

// Every proxy pool change that moves where scan traffic goes asks for step-up,
// whatever the organization's policy (the critical tier is never off): a
// session outside the window gets 403 STEP_UP_REQUIRED, a fresh one reaches
// the handler. Reads and the Test button send no scan traffic and never ask.
func TestProxyPoolRoutes_ChangesNeedStepUp(t *testing.T) {
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil

	gen := jwt.NewGenerator(jwt.TokenConfig{Secret: "proxy-pool-step-up-route-test-secret-0123456789", Issuer: "test",
		AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour})
	auth := middleware.UnifiedAuth(middleware.UnifiedAuthConfig{Provider: config.AuthProviderLocal, LocalValidator: gen})
	setPerms := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			perms := strings.Split(r.Header.Get("X-Test-Perms"), ",")
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middleware.PermissionsKey, perms)))
		})
	}
	tok, err := gen.GenerateTenantScopedAccessToken(shared.NewID().String(), "a@acme.test", "A",
		shared.NewID().String(), jwt.TenantMembership{TenantID: shared.NewID().String(), TenantSlug: "acme", Role: "admin"},
		false, 0, "password")
	if err != nil {
		t.Fatal(err)
	}
	admin := strings.Join([]string{permission.SensorEgressRead.String(), permission.SensorEgressWrite.String(),
		permission.SensorEgressDelete.String()}, ",")

	// build serves the routes with the given session age and policy provider
	// (nil: the organization has no saved policy).
	build := func(t *testing.T, authAt time.Time, policies middleware.StepUpPolicyProvider) func(method, path string) (int, string) {
		withStepUpChecker(t, steppedUpAt(authAt))
		stepUpPolicies = policies // restored by withStepUpChecker
		router := infrahttp.NewChiRouter()
		registerProxyPoolRoutes(router, &handler.ProxyPoolHandler{}, auth, setPerms)
		mux := router.(interface{ Handler() http.Handler }).Handler()
		return func(method, path string) (code int, errCode string) {
			defer func() {
				if recover() != nil {
					code = reachedHandler // a zero handler panics on its nil service
				}
			}()
			req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
			req.Header.Set("X-Test-Perms", admin)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			var e struct {
				Code string `json:"code"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &e)
			return rec.Code, e.Code
		}
	}

	id, epID, sensorID := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	changes := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/proxy-pools"},
		{http.MethodPatch, "/api/v1/proxy-pools/" + id},
		{http.MethodPut, "/api/v1/proxy-pools/" + id + "/endpoints"},
		{http.MethodPatch, "/api/v1/proxy-pools/" + id + "/endpoints/" + epID},
		{http.MethodPut, "/api/v1/proxy-pools/assignments/" + sensorID},
		{http.MethodDelete, "/api/v1/proxy-pools/" + id},
	}
	allowed := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/proxy-pools"},
		{http.MethodGet, "/api/v1/proxy-pools/assignments"},
		{http.MethodGet, "/api/v1/proxy-pools/" + id},
		{http.MethodGet, "/api/v1/proxy-pools/" + id + "/tests"},
		{http.MethodPost, "/api/v1/proxy-pools/" + id + "/test"},
	}
	stale := time.Now().Add(-11 * time.Minute)
	for name, policies := range map[string]middleware.StepUpPolicyProvider{
		"no saved policy":   nil,
		"sensitive tier on": sensitiveOnPolicies(),
		"default policy":    routePolicies{p: stepup.DefaultPolicy()},
	} {
		t.Run(name, func(t *testing.T) {
			old := build(t, stale, policies)
			for _, c := range changes {
				if code, ec := old(c.method, c.path); code != http.StatusForbidden || ec != string(middleware.CodeStepUpRequired) {
					t.Errorf("%s %s outside the window: %d %q, want 403 %s", c.method, c.path, code, ec, middleware.CodeStepUpRequired)
				}
			}
			for _, c := range allowed {
				if code, ec := old(c.method, c.path); code == http.StatusForbidden && strings.HasPrefix(ec, "STEP_UP") {
					t.Errorf("%s %s asked for step-up", c.method, c.path)
				}
			}
			fresh := build(t, time.Now(), policies)
			for _, c := range changes {
				// The handler may refuse the empty body; only step-up must not.
				if code, ec := fresh(c.method, c.path); code == http.StatusForbidden || strings.HasPrefix(ec, "STEP_UP") {
					t.Errorf("%s %s with a fresh proof: %d %q, want it to pass step-up", c.method, c.path, code, ec)
				}
			}
		})
	}
}
