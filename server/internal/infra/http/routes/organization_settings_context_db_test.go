package routes

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// Routes under /api/v1/organization name no organization in their address: a
// handler that looks for it there answers "Tenant context required" to
// everybody. Every settings page of that kind answers its administrator, and
// owner confirmation is read, saved and audited for the session's
// organization only.
func TestOrganizationSettings_UseTheSessionsOrganization_DB(t *testing.T) {
	h := newDSHarness(t)
	db, log := &postgres.DB{DB: h.db}, logger.NewNop()
	other := shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'other', $2)`, other.String(), "os-"+other.String())
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})

	admin := true
	auth := Middleware(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), middleware.UserIDKey, h.owner.String())
			ctx = context.WithValue(ctx, middleware.TenantIDKey, h.tenant.String())
			ctx = context.WithValue(ctx, middleware.IsAdminKey, admin)
			ctx = context.WithValue(ctx, middleware.PermissionsKey, []string{"settings:read", "settings:write", "findings:read", "assets:read"})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	})
	svc := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
		tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
	th := handler.NewTenantHandler(svc, validator.New(), log)
	router := infrahttp.NewChiRouter()
	for _, register := range []func(Router, *handler.TenantHandler, Middleware, Middleware){
		registerOwnerConfirmationSettingsRoutes, registerRetestSettingsRoutes, registerClosureSettingsRoutes,
		registerVulnMatchingSettingsRoutes, registerBranchStateSettingsRoutes, registerLicensePolicySettingsRoutes,
		registerAssetReconciliationSettingsRoutes, registerCycleSettingsRoutes, registerSharedSensorsSettingsRoutes,
		registerFindingViewSettingsRoutes, registerFindingCorrelationSettingsRoutes, registerEvidenceSettingsRoutes, registerLastModelChangeRoute,
		registerEmergingThreatSettingsRoutes, registerAPIKeySettingsRoutes, registerCredentialSettingsRoutes,
	} {
		register(router, th, auth, nil)
	}
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)
	do := func(method, path, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(context.Background(), method, srv.URL+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	n := 0
	if err := router.Walk(func(method, path string, _ http.Handler) error {
		if method != http.MethodGet || strings.Contains(path, "{") {
			return nil
		}
		n++
		if st, body := do(method, path, ""); st >= 500 || strings.Contains(body, "Tenant context required") {
			t.Errorf("GET %s: %d %s", path, st, body)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n < 12 {
		t.Fatalf("only %d settings pages were asked", n)
	}

	const path = "/api/v1/organization/settings/owner-confirmation"
	if st, body := do(http.MethodPut, path, `{"disabled": true, "interval_days": 90}`); st != http.StatusOK {
		t.Fatalf("save: %d %s", st, body)
	}
	if st, body := do(http.MethodGet, path, ""); st != http.StatusOK || !strings.Contains(body, `"interval_days":90`) || !strings.Contains(body, `"disabled":true`) {
		t.Errorf("read after saving: %d %s", st, body)
	}
	days := func(org shared.ID) (v string) {
		if err := h.db.QueryRowContext(context.Background(), `SELECT COALESCE(settings->'owner_confirmation'->>'interval_days', '') FROM tenants WHERE id = $1`, org.String()).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if a, b := days(h.tenant), days(other); a != "90" || b != "" {
		t.Errorf("stored interval: own organization %q, the other %q; want 90 and none", a, b)
	}
	var events int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'tenant.owner_confirmation_updated'`, h.tenant.String()).Scan(&events); err != nil || events != 1 {
		t.Errorf("audit rows of the change = %d (%v), want 1", events, err)
	}
	admin = false
	if st, _ := do(http.MethodPut, path, `{"interval_days": 100}`); st != http.StatusForbidden {
		t.Errorf("a member saves: %d, want 403", st)
	}
}
