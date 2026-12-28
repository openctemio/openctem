package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ciRoutePlaces says what each console route of CI needs. Only the runs open
// to scans:ci:runs:read; the default for a new route is the wide permission.
var ciRoutePlaces = map[string][]permission.Permission{ //nolint:gochecknoglobals // fixed table
	"GET /api/v1/ci/runs":      {permission.CIRead, permission.CIRunsRead},
	"GET /api/v1/ci/runs/{id}": {permission.CIRead, permission.CIRunsRead},

	"GET /api/v1/ci/settings":                                       {permission.CIRead},
	"PUT /api/v1/ci/settings":                                       {permission.CIWrite},
	"GET /api/v1/ci/trust-configs":                                  {permission.CIRead},
	"POST /api/v1/ci/trust-configs":                                 {permission.CIWrite},
	"POST /api/v1/ci/trust-configs/preview":                         {permission.CIWrite},
	"GET /api/v1/ci/trust-configs/{id}":                             {permission.CIRead},
	"PUT /api/v1/ci/trust-configs/{id}":                             {permission.CIWrite},
	"DELETE /api/v1/ci/trust-configs/{id}":                          {permission.CIWrite},
	"GET /api/v1/ci/trust-configs/{id}/new-repositories":            {permission.CIWrite},
	"POST /api/v1/ci/trust-configs/{id}/new-repositories/decisions": {permission.CIWrite},
	"POST /api/v1/ci/trust-configs/{id}/allow":                      {permission.CIWrite},
	"GET /api/v1/ci/trust-refusals":                                 {permission.CIWrite},
	"GET /api/v1/ci/trust-refusals/unverified":                      {permission.CIWrite},
	"GET /api/v1/ci/pipelines":                                      {permission.CIRead},
	"GET /api/v1/ci/pipelines/{id}":                                 {permission.CIRead},
	"POST /api/v1/ci/pipelines/{id}/retire":                         {permission.CIWrite},
	"GET /api/v1/ci/pipelines/{id}/retire-preview":                  {permission.CIWrite},
	"GET /api/v1/ci/coverage":                                       {permission.CIRead},
	"PUT /api/v1/ci/coverage/expectations/{id}":                     {permission.CIPolicy},
	"DELETE /api/v1/ci/coverage/expectations/{id}":                  {permission.CIPolicy},
	"GET /api/v1/ci/gate-policies":                                  {permission.CIRead},
	"POST /api/v1/ci/gate-policies":                                 {permission.CIPolicy},
	"PATCH /api/v1/ci/gate-policies/{id}":                           {permission.CIPolicy},
	"DELETE /api/v1/ci/gate-policies/{id}":                          {permission.CIPolicy},
	"GET /api/v1/ci/code-scanning/settings":                         {permission.CIRead},
	"PUT /api/v1/ci/code-scanning/settings":                         {permission.CIWrite},
	"GET /api/v1/ci/code-scanning/repositories":                     {permission.CIRead},
	"GET /api/v1/ci/code-scanning/repositories/{id}":                {permission.CIRead},
	"PUT /api/v1/ci/code-scanning/repositories/{id}/settings":       {permission.CIWrite},
	"DELETE /api/v1/ci/code-scanning/repositories/{id}/settings":    {permission.CIWrite},
	"POST /api/v1/ci/code-scanning/repositories/{id}/baseline":      {permission.CIWrite},
	"GET /api/v1/ci/gate-settings/{id}":                             {permission.CIRead},
	"GET /api/v1/ci/gate-baselines/{id}":                            {permission.CIRead},
	"PUT /api/v1/ci/gate-baselines/{id}":                            {permission.CIPolicy},
	"DELETE /api/v1/ci/gate-baselines/{id}":                         {permission.CIPolicy},
	"GET /api/v1/ci/gate-overrides":                                 {permission.CIRead},
	"POST /api/v1/ci/gate-overrides":                                {permission.CIOverride},
	"POST /api/v1/ci/gate-overrides/{id}/revoke":                    {permission.CIOverride},
	"GET /api/v1/ci/scm-apps":                                       {permission.CIRead},
	"POST /api/v1/ci/scm-apps/github/install-url":                   {permission.CIWrite},
	"POST /api/v1/ci/scm-apps/github/installations":                 {permission.CIWrite},
	"DELETE /api/v1/ci/scm-apps/installations/{id}":                 {permission.CIWrite},
	"POST /api/v1/ci/scm-apps/gitlab-connections":                   {permission.CIWrite},
	"DELETE /api/v1/ci/scm-apps/gitlab-connections/{id}":            {permission.CIWrite},
}

// Every console route of CI is in the table and refuses a caller who holds
// only what the table does not name for it. A route nobody placed fails.
func TestCIRoutes_EveryRouteHasItsPlace(t *testing.T) {
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil

	gen := jwt.NewGenerator(jwt.TokenConfig{Secret: "ci-route-table-test-secret-0123456789abcd", Issuer: "test",
		AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour})
	auth := middleware.UnifiedAuth(middleware.UnifiedAuthConfig{Provider: config.AuthProviderLocal, LocalValidator: gen})
	// The fresh permissions decide alone; the ones in the token would add
	// every read of its role.
	setPerms := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			perms := strings.Split(r.Header.Get("X-Test-Perms"), ",")
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middleware.FetchedPermissionsKey, perms)))
		})
	}
	pass := func(next http.Handler) http.Handler { return next }
	router := infrahttp.NewChiRouter()
	registerCIRoutes(router, &handler.CIAdminHandler{}, nil, auth, setPerms, pass, nil, logger.NewNop())
	registerSCMAppRoutes(router, &handler.SCMAppHandler{}, auth, setPerms, pass, logger.NewNop())
	mux := router.(interface{ Handler() http.Handler }).Handler()

	tok, err := gen.GenerateTenantScopedAccessToken(shared.NewID().String(), "m@acme.test", "M", shared.NewID().String(),
		jwt.TenantMembership{TenantID: shared.NewID().String(), TenantSlug: "acme", Role: "viewer"}, false, 0, "password")
	if err != nil {
		t.Fatal(err)
	}
	// allowed reports whether the permission gate let the call through. A
	// refusal counts only when it names permissions: any other 401 or
	// 403 means the call never reached the gate. A 404 is a zero handler's.
	allowed := func(p permission.Permission, method, path string) (ok bool) {
		defer func() {
			if recover() != nil {
				ok = true // a zero handler panics on its nil service: past the gate
			}
		}()
		req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		req.Header.Set("X-Test-Perms", p.String())
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var ref struct {
			Details middleware.PermissionDeniedDetails `json:"details"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &ref)
		if len(ref.Details.MissingPermissions)+len(ref.Details.AnyOf) > 0 {
			return false
		}
		if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
			t.Errorf("%s %s with %s never reached the permission gate: %d %s", method, path, p, rec.Code, rec.Body.String())
		}
		return true
	}

	seen := map[string]bool{}
	id := shared.NewID().String()
	err = chi.Walk(mux.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		route = strings.TrimSuffix(route, "/")
		if !strings.HasPrefix(route, "/api/v1/ci/") {
			return nil
		}
		key := method + " " + route
		want, placed := ciRoutePlaces[key]
		if !placed {
			t.Errorf("%s is not in ciRoutePlaces: place it; the default is scans:ci:read", key)
			return nil
		}
		seen[key] = true
		path := strings.ReplaceAll(route, "{id}", id)
		if key == "GET /api/v1/ci/scm-apps" {
			path += "/"
		}
		for _, p := range []permission.Permission{permission.CIRead, permission.CIRunsRead, permission.CIWrite, permission.CIPolicy, permission.CIOverride} {
			if got, accepted := allowed(p, method, path), slices.Contains(want, p); got != accepted {
				t.Errorf("%s with %s: accepted=%v, want %v", key, p, got, accepted)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key := range ciRoutePlaces {
		if !seen[key] {
			t.Errorf("%s is in ciRoutePlaces but not registered", key)
		}
	}
}
