package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestRequireAdminStepUp(t *testing.T) {
	now := time.Now()
	a := admin.Reconstitute(shared.NewID(), "root@example.com", "Root", admin.AdminRoleSuperAdmin, true,
		nil, nil, "", 0, nil, nil, "", now, nil, now)
	sess := &admin.Session{ID: shared.NewID(), AdminID: a.ID(), MFAVerified: true}

	cases := []struct {
		name      string
		confirmer AdminStepUpConfirmer
		noAdmin   bool
		header    string
		wantCode  int
		wantBody  string
		wantNext  bool
	}{
		{name: "no session", noAdmin: true, confirmer: AdminStepUpFunc(nil), wantCode: http.StatusUnauthorized},
		{name: "nil confirmer refuses", wantCode: http.StatusServiceUnavailable},
		{name: "no code", confirmer: refuse(admin.ErrStepUpRequired), wantCode: http.StatusUnauthorized, wantBody: string(CodeAdminStepUpRequired)},
		{name: "wrong code", header: "000000", confirmer: refuse(admin.ErrInvalidMFACode), wantCode: http.StatusUnauthorized, wantBody: string(CodeAdminStepUpRequired)},
		{name: "no authenticator", header: "123456", confirmer: refuse(admin.ErrStepUpUnavailable), wantCode: http.StatusForbidden, wantBody: string(CodeAdminStepUpUnavailable)},
		{name: "store error", header: "123456", confirmer: refuse(errors.New("db down")), wantCode: http.StatusInternalServerError},
		{name: "confirmed", header: " 123456 ", confirmer: AdminStepUpFunc(func(_ context.Context, got *admin.AdminUser, s *admin.Session, code, purpose string, _ AdminStepUpClient) error {
			if got != a || s != sess || code != "123456" || purpose != "admin.provision" {
				return errors.New("unexpected arguments")
			}
			return nil
		}), wantCode: http.StatusNoContent, wantNext: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reached := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				if !AdminSteppedUp(r.Context()) {
					t.Error("a confirmed request must carry the stepped-up mark")
				}
				w.WriteHeader(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/administrators/", nil)
			if !tc.noAdmin {
				ctx := withAdmin(req.Context(), a, AdminAuthMethodSession)
				ctx = context.WithValue(ctx, AdminSessionKey, sess)
				req = req.WithContext(ctx)
			}
			if tc.header != "" {
				req.Header.Set(AdminStepUpHeader, tc.header)
			}
			rec := httptest.NewRecorder()
			var c AdminStepUpConfirmer
			if tc.confirmer != nil {
				c = tc.confirmer
			}
			RequireAdminStepUp(c, "admin.provision")(next).ServeHTTP(rec, req)
			if rec.Code != tc.wantCode || reached != tc.wantNext || !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("got %d next=%v %s; want %d next=%v %q", rec.Code, reached, rec.Body.String(), tc.wantCode, tc.wantNext, tc.wantBody)
			}
		})
	}
	if AdminSteppedUp(context.Background()) {
		t.Fatal("a plain context is not stepped up")
	}
}

// The refusal says when a confirmation covers this action only, so the dialog
// does not promise five minutes. Elevation opens the window and says nothing.
func TestAdminStepUpRefusal_SaysWhenItAsksEveryTime(t *testing.T) {
	now := time.Now()
	a := admin.Reconstitute(shared.NewID(), "root@example.com", "Root", admin.AdminRoleSuperAdmin, true,
		nil, nil, "", 0, nil, nil, "", now, nil, now)
	for _, cause := range []error{admin.ErrStepUpRequired, admin.ErrInvalidMFACode, admin.ErrWebAuthnRequired} {
		for _, tc := range []struct {
			name string
			mw   func(AdminStepUpConfirmer, string) func(http.Handler) http.Handler
			want bool
		}{
			{"window", RequireAdminStepUp, false},
			{"fresh", RequireAdminFreshStepUp, true},
			{"elevation", RequireAdminFreshStepUpOpensWindow, false},
		} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
			req = req.WithContext(withAdmin(req.Context(), a, AdminAuthMethodSession))
			rec := httptest.NewRecorder()
			tc.mw(refuse(cause), "x")(http.NotFoundHandler()).ServeHTTP(rec, req)
			if got := strings.Contains(rec.Body.String(), `"every_time":true`); got != tc.want {
				t.Errorf("%s, %v: every_time %v, want %v: %s", tc.name, cause, got, tc.want, rec.Body)
			}
		}
	}
}

func refuse(err error) AdminStepUpConfirmer {
	return AdminStepUpFunc(func(context.Context, *admin.AdminUser, *admin.Session, string, string, AdminStepUpClient) error {
		return err
	})
}

// The refusal of an action that asks for its own fresh proof names the action,
// so the console can ask the security key for exactly that one. An ordinary
// action does not: its confirmation opens the step-up window.
func TestRequireAdminFreshStepUp_RefusalNamesTheAction(t *testing.T) {
	now := time.Now()
	a := admin.Reconstitute(shared.NewID(), "root@example.com", "Root", admin.AdminRoleSuperAdmin, true,
		nil, nil, "", 0, nil, nil, "", now, nil, now)
	gates := map[string]struct {
		gate func(AdminStepUpConfirmer, string) func(http.Handler) http.Handler
		want bool
	}{
		"ordinary":  {RequireAdminStepUp, false},
		"fresh":     {RequireAdminFreshStepUp, true},
		"elevation": {RequireAdminFreshStepUpOpensWindow, true},
	}
	for name, g := range gates {
		for _, cause := range []error{admin.ErrStepUpRequired, admin.ErrInvalidMFACode, admin.ErrWebAuthnRequired} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/admin/x", nil)
			req = req.WithContext(withAdmin(req.Context(), a, AdminAuthMethodSession))
			rec := httptest.NewRecorder()
			g.gate(refuse(cause), "webauthn.register")(http.NotFoundHandler()).ServeHTTP(rec, req)
			if got := strings.Contains(rec.Body.String(), `"action":"webauthn.register"`); got != g.want {
				t.Errorf("%s, %v: names the action %v, want %v: %s", name, cause, got, g.want, rec.Body.String())
			}
		}
	}
}
