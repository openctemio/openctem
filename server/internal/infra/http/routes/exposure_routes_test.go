package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A finding can become accepted or false_positive only through the approval
// workflow (request with findings:write, approve with findings:approve). The
// same dispositions on an exposure were open to any findings:write holder.
// They now need findings:approve; resolve and reactivate keep findings:write.
func TestExposureRoutes_DispositionsNeedApprover(t *testing.T) {
	const exposurePath = "/api/v1/exposures/01a0f6e2-35a7-7cae-af10-874c1481fe6e"

	serve := func(perms []string, method, path string) (code int, reachedHandler bool) {
		router := infrahttp.NewChiRouter()
		as := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := context.WithValue(r.Context(), middleware.IsAdminKey, false)
				ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
				ctx = context.WithValue(ctx, middleware.TenantIDKey, "01a0f6e2-35a7-7cae-af10-874c1481fe6f")
				next.ServeHTTP(w, r.WithContext(ctx))
			})
		}
		passthrough := func(next http.Handler) http.Handler { return next }
		// A nil service makes the handler panic once the gate lets the
		// request through, which is how "reached the handler" is observed.
		registerExposureRoutes(router, handler.NewExposureHandler(nil, nil, nil, logger.NewNop()), as, nil, passthrough)
		mux := router.(interface{ Handler() http.Handler }).Handler()
		defer func() {
			if recover() != nil {
				reachedHandler = true
			}
		}()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(`{"reason":"x"}`)))
		return rec.Code, false
	}

	member := []string{permission.FindingsRead.String(), permission.FindingsWrite.String(), permission.ExposuresTriage.String()}
	approver := append([]string{permission.FindingsApprove.String()}, member...)
	// findings:write / findings:approve without findings:exposures:triage: the
	// exposure dispositions are refused (D-4).
	noTriage := []string{permission.FindingsRead.String(), permission.FindingsWrite.String(), permission.FindingsApprove.String()}
	for _, action := range []string{"/accept", "/false-positive", "/resolve", "/reactivate"} {
		if code, reached := serve(noTriage, http.MethodPost, exposurePath+action); reached || code != http.StatusForbidden {
			t.Errorf("without findings:exposures:triage, POST %s: code=%d reached=%v, want 403", action, code, reached)
		}
	}

	for _, action := range []string{"/accept", "/false-positive"} {
		if code, reached := serve(member, http.MethodPost, exposurePath+action); reached || code != http.StatusForbidden {
			t.Errorf("findings:write only, POST %s: code=%d reached=%v, want 403", action, code, reached)
		}
		if _, reached := serve(approver, http.MethodPost, exposurePath+action); !reached {
			t.Errorf("findings:approve, POST %s: did not reach the handler", action)
		}
	}
	for _, action := range []string{"/resolve", "/reactivate"} {
		if _, reached := serve(member, http.MethodPost, exposurePath+action); !reached {
			t.Errorf("findings:write, POST %s: did not reach the handler", action)
		}
	}
}

// Leaked-credential accept / false-positive set the same exposure dispositions,
// so credentials:write alone (e.g. a custom role) must not reach them.
func TestCredentialRoutes_DispositionsNeedApprover(t *testing.T) {
	const credPath = "/api/v1/credentials/01a0f6e2-35a7-7cae-af10-874c1481fe6e"

	serve := func(perms []string, path string) (code int, reachedHandler bool) {
		router := infrahttp.NewChiRouter()
		as := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := context.WithValue(r.Context(), middleware.IsAdminKey, false)
				ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
				ctx = context.WithValue(ctx, middleware.TenantIDKey, "01a0f6e2-35a7-7cae-af10-874c1481fe6f")
				next.ServeHTTP(w, r.WithContext(ctx))
			})
		}
		passthrough := func(next http.Handler) http.Handler { return next }
		registerCredentialRoutes(router, handler.NewCredentialImportHandler(nil, nil, logger.NewNop()), as, passthrough, passthrough)
		mux := router.(interface{ Handler() http.Handler }).Handler()
		defer func() {
			if recover() != nil {
				reachedHandler = true
			}
		}()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(`{}`)))
		return rec.Code, false
	}

	writer := []string{permission.CredentialsRead.String(), permission.CredentialsWrite.String()}
	approver := append([]string{permission.FindingsApprove.String()}, writer...)

	for _, action := range []string{"/accept", "/false-positive"} {
		if code, reached := serve(writer, credPath+action); reached || code != http.StatusForbidden {
			t.Errorf("credentials:write only, POST %s: code=%d reached=%v, want 403", action, code, reached)
		}
		if _, reached := serve(approver, credPath+action); !reached {
			t.Errorf("credentials:write + findings:approve, POST %s: did not reach the handler", action)
		}
	}
	for _, action := range []string{"/resolve", "/reactivate"} {
		if _, reached := serve(writer, credPath+action); !reached {
			t.Errorf("credentials:write, POST %s: did not reach the handler", action)
		}
	}
}

// Showing a leaked password follows its own permission and nothing else: the
// name of a role decides nothing. A custom role with it passes; the security
// roles, which read and handle leaked accounts, do not.
func TestCredentialRoutes_RevealFollowsThePermissionOnly(t *testing.T) {
	withStepUpChecker(t, alwaysSteppedUp{})
	serve := func(perms []string, admin bool) (code int, reached bool) {
		router := infrahttp.NewChiRouter()
		as := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := context.WithValue(r.Context(), middleware.IsAdminKey, admin)
				ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
				ctx = context.WithValue(ctx, middleware.TenantIDKey, "01a0f6e2-35a7-7cae-af10-874c1481fe6f")
				ctx = context.WithValue(ctx, middleware.UserIDKey, "01a0f6e2-35a7-7cae-af10-874c1481fe70")
				ctx = context.WithValue(ctx, middleware.SessionIDKey, "s")
				next.ServeHTTP(w, r.WithContext(ctx))
			})
		}
		pass := func(next http.Handler) http.Handler { return next }
		registerCredentialRoutes(router, handler.NewCredentialImportHandler(nil, nil, logger.NewNop()), as, pass, pass)
		rec := httptest.NewRecorder()
		router.(interface{ Handler() http.Handler }).Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost,
			"/api/v1/credentials/01a0f6e2-35a7-7cae-af10-874c1481fe6e/reveal", strings.NewReader(`{}`)))
		// The handler of this test has no audit log, so it answers 503.
		return rec.Code, rec.Code == http.StatusServiceUnavailable
	}
	reveal := permission.CredentialsReveal.String()
	if code, reached := serve([]string{reveal}, false); !reached {
		t.Errorf("a custom role with the right: %d", code)
	}
	if code, reached := serve(nil, true); !reached {
		t.Errorf("an administrator: %d", code)
	}
	for _, tpl := range permission.RoleTemplates() {
		perms := make([]string, 0, len(tpl.Permissions))
		for _, p := range tpl.Permissions {
			perms = append(perms, p.String())
		}
		if slices.Contains(perms, reveal) {
			t.Errorf("template %s holds %s by default", tpl.ID, reveal)
		}
		if code, reached := serve(perms, false); reached || code != http.StatusForbidden {
			t.Errorf("template %s: %d, want 403", tpl.ID, code)
		}
	}
	for _, role := range []tenant.Role{tenant.RoleMember, tenant.RoleViewer} {
		for _, p := range permission.GetPermissionsForRole(role) {
			if strings.HasPrefix(p.String(), "findings:credentials:") {
				t.Errorf("%s holds %s by default", role, p)
			}
		}
	}
}
