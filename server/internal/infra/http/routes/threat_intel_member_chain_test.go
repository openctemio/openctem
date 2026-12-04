package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// tiMembers answers the membership of one user in one tenant: nil is "no
// membership" (removed), else the given row, and only for its own user and
// tenant (a token naming another organization finds no membership).
type tiMembers struct{ m *tenant.Membership }

func (r tiMembers) GetMembership(_ context.Context, userID, tenantID shared.ID) (*tenant.Membership, error) {
	if r.m == nil {
		return nil, shared.ErrNotFound
	}
	if r.m.UserID() != userID || r.m.TenantID() != tenantID {
		return nil, shared.ErrNotFound
	}
	return r.m, nil
}

// The threat intel routes carry organization figures (/stats counts the
// organization's exposures), so they run on the organization chain: a
// member removed or suspended from the organization named in a still-valid
// token is refused at once, the module gate applies, and only the platform
// freshness banner stays readable by any signed-in user.
func TestThreatIntelRoutes_RemovedMemberRefusedAtOnce(t *testing.T) {
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware = nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil

	u, err := userdom.NewProvisionedLocalUser("analyst@acme.test", "Analyst")
	if err != nil {
		t.Fatal(err)
	}
	tenantID, otherTenantID := shared.NewID(), shared.NewID()
	active, err := tenant.NewMembership(u.ID(), tenantID, tenant.RoleMember, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	suspended := tenant.ReconstituteMembershipWithStatus(shared.NewID(), u.ID(), tenantID, tenant.RoleMember, nil,
		now.Add(-time.Hour), tenant.MemberStatusSuspended, &now, nil)

	// The token still names the tenant and still lists the permission: only
	// the membership check can refuse.
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), middleware.LocalUserKey, u)
			tid := tenantID.String()
			if r.Header.Get("X-Test-Other-Tenant") != "" {
				tid = otherTenantID.String() // a token for an organization the user is not a member of
			}
			perms := []string{permission.VulnerabilitiesRead.String()}
			if r.Header.Get("X-Test-No-Permission") != "" {
				perms = []string{permission.AssetsRead.String()}
			}
			ctx = context.WithValue(ctx, middleware.TenantIDKey, tid)
			ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	moduleOff := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Module-Off") != "" {
				w.WriteHeader(http.StatusPaymentRequired) // a code no other layer answers
				return
			}
			next.ServeHTTP(w, r)
		})
	}

	serve := func(m *tenant.Membership, method, path string, moduleIsOff bool, headers ...string) (code int) {
		activeMembershipFromJWTMiddleware = middleware.RequireActiveMembershipFromJWT(tiMembers{m: m})
		router := infrahttp.NewChiRouter()
		registerThreatIntelRoutes(router, handler.NewThreatIntelHandler(nil, nil, logger.NewNop()), auth, nil, moduleOff)
		mux := router.(interface{ Handler() http.Handler }).Handler()
		defer func() {
			if recover() != nil {
				code = reachedHandler // the handler has no service: it ran
			}
		}()
		var body *strings.Reader
		if method == http.MethodPost {
			body = strings.NewReader(`{"cve_ids":["CVE-2024-0001"]}`)
		} else {
			body = strings.NewReader("")
		}
		req := httptest.NewRequestWithContext(context.Background(), method, path, body)
		if moduleIsOff {
			req.Header.Set("X-Test-Module-Off", "1")
		}
		for _, h := range headers {
			req.Header.Set(h, "1")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}

	tenantRoutes := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/threat-intel/stats"},
		{http.MethodGet, "/api/v1/threat-intel/sync"},
		{http.MethodGet, "/api/v1/threat-intel/sync/epss"},
		{http.MethodGet, "/api/v1/threat-intel/enrich/CVE-2024-0001"},
		{http.MethodPost, "/api/v1/threat-intel/enrich"},
		{http.MethodGet, "/api/v1/threat-intel/epss/stats"},
		{http.MethodGet, "/api/v1/threat-intel/epss/CVE-2024-0001"},
		{http.MethodGet, "/api/v1/threat-intel/kev/stats"},
		{http.MethodGet, "/api/v1/threat-intel/kev/CVE-2024-0001"},
	}
	for _, tc := range tenantRoutes {
		if got := serve(nil, tc.method, tc.path, false); got != http.StatusForbidden && got != http.StatusUnauthorized {
			t.Errorf("removed member: %s %s = %d, want 401/403", tc.method, tc.path, got)
		}
		if got := serve(suspended, tc.method, tc.path, false); got != http.StatusForbidden && got != http.StatusUnauthorized {
			t.Errorf("suspended member: %s %s = %d, want 401/403", tc.method, tc.path, got)
		}
		if got := serve(active, tc.method, tc.path, false, "X-Test-Other-Tenant"); got != http.StatusForbidden && got != http.StatusUnauthorized {
			t.Errorf("token for another organization: %s %s = %d, want 401/403", tc.method, tc.path, got)
		}
		if got := serve(active, tc.method, tc.path, false, "X-Test-No-Permission"); got != http.StatusForbidden {
			t.Errorf("active member without vulnerabilities:read: %s %s = %d, want 403", tc.method, tc.path, got)
		}
		if got := serve(active, tc.method, tc.path, true); got != http.StatusPaymentRequired {
			t.Errorf("module off: %s %s = %d, want the module gate's answer", tc.method, tc.path, got)
		}
		if got := serve(active, tc.method, tc.path, false); got == http.StatusForbidden || got == http.StatusUnauthorized {
			t.Errorf("active member: %s %s = %d, want the handler", tc.method, tc.path, got)
		}
	}
	// The platform freshness banner has no organization data.
	if got := serve(nil, http.MethodGet, "/api/v1/threat-intel/freshness", true); got == http.StatusForbidden || got == http.StatusPaymentRequired {
		t.Errorf("freshness for a signed-in user without membership = %d, want the handler", got)
	}
}
