package routes

// POST /api/v1/groups may carry the team's access and first members. Each asks
// for what its own route asks (PUT /groups/{id}/access, POST
// /groups/{id}/members), before anything is written.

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
	"github.com/openctemio/openctem/server/pkg/jwt"
)

func TestGroupCreateRoute_AccessAndMembersAreGated(t *testing.T) {
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil
	withStepUpChecker(t, steppedUpAt(time.Now().Add(-11*time.Minute)))
	withSensitiveOn()

	gen := jwt.NewGenerator(jwt.TokenConfig{Secret: "group-create-route-test-secret-012345678", Issuer: "test",
		AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour})
	auth := middleware.UnifiedAuth(middleware.UnifiedAuthConfig{Provider: config.AuthProviderLocal, LocalValidator: gen})
	router := infrahttp.NewChiRouter()
	setPerms := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			perms := strings.Split(r.Header.Get("X-Test-Perms"), ",")
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middleware.PermissionsKey, perms)))
		})
	}
	registerGroupRoutes(router, &handler.GroupHandler{}, auth, setPerms)
	mux := router.(interface{ Handler() http.Handler }).Handler()

	tok, err := gen.GenerateTenantScopedAccessToken(shared.NewID().String(), "m@example.com", "M",
		shared.NewID().String(), jwt.TenantMembership{TenantID: shared.NewID().String(), TenantSlug: "acme", Role: "member"},
		false, 0, "password")
	if err != nil {
		t.Fatal(err)
	}
	call := func(perms []permission.Permission, body string) (code int, errCode string) {
		defer func() {
			if recover() != nil {
				code = reachedHandler // a zero handler panics on its nil service
			}
		}()
		names := make([]string, len(perms))
		for i, p := range perms {
			names[i] = p.String()
		}
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/groups", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		req.Header.Set("X-Test-Perms", strings.Join(names, ","))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		// The handler's own answer to a test request without a local user.
		if strings.Contains(rec.Body.String(), "User context required") {
			return reachedHandler, ""
		}
		var e struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		return rec.Code, e.Code
	}

	write := []permission.Permission{permission.GroupsWrite}
	all := []permission.Permission{permission.GroupsWrite, permission.RolesAssign, permission.GroupsMembers}
	const (
		plain   = `{"name":"T"}`
		empty   = `{"name":"T","access":{"presets":[],"scope_mode":"specific"},"members":[]}`
		preset  = `{"name":"T","access":{"presets":["security-analyst"],"scope_mode":"specific"}}`
		every   = `{"name":"T","access":{"presets":[],"scope_mode":"all_assets"}}`
		members = `{"name":"T","members":[{"user_id":"00000000-0000-0000-0000-0000000000aa","role":"member"}]}`
	)
	// Without access and members the call is what it was.
	for _, body := range []string{plain, empty} {
		if code, ec := call(write, body); code != reachedHandler {
			t.Errorf("%s: %d %q, want the handler", body, code, ec)
		}
	}
	// Access: the permission to hand out roles, then a recent confirmation.
	for _, body := range []string{preset, every} {
		if code, ec := call(write, body); code != http.StatusForbidden || strings.HasPrefix(ec, "STEP_UP") {
			t.Errorf("%s without roles:assign: %d %q, want 403 permission denied", body, code, ec)
		}
		if code, ec := call(all, body); code != http.StatusForbidden || ec != string(middleware.CodeStepUpRequired) {
			t.Errorf("%s outside the window: %d %q, want 403 %s", body, code, ec, middleware.CodeStepUpRequired)
		}
	}
	// Members: the permission to manage members; no confirmation, as when they
	// are added later.
	if code, ec := call(write, members); code != http.StatusForbidden || strings.HasPrefix(ec, "STEP_UP") {
		t.Errorf("members without groups:members: %d %q, want 403 permission denied", code, ec)
	}
	if code, ec := call(all, members); code != reachedHandler {
		t.Errorf("members with the permission: %d %q, want the handler", code, ec)
	}
}
