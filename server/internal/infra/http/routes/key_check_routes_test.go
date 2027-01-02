package routes

// Who may change the switch that lets scans check whether keys found in
// source code still work. It is part of the security settings, so it is the
// organization's owner with a recent sign-in and nobody else: not an
// administrator, a member, an API key or a connected AI application.

import (
	"context"
	"net/http"
	"testing"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

const keyCheckRoute = "PATCH /api/v1/tenants/acme/settings/security"

func TestKeyCheckOwnerOnly(t *testing.T) {
	withStepUpChecker(t, alwaysSteppedUp{})

	t.Run("owner reaches the handler", func(t *testing.T) {
		h, tn, m := newStepUpRouteHarness(t)
		if code, errCode := h.call(h.mux(t, h.jwtAuth, tn, m), keyCheckRoute); code != reachedHandler {
			t.Fatalf("owner: %d %s", code, errCode)
		}
	})
	for _, role := range []tenant.Role{tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer} {
		t.Run(role.String(), func(t *testing.T) {
			h, tn, owner := newStepUpRouteHarness(t)
			m, err := tenant.NewMembership(owner.UserID(), tn.ID(), role, nil)
			if err != nil {
				t.Fatal(err)
			}
			if code, errCode := h.call(h.mux(t, h.jwtAuth, tn, m), keyCheckRoute); code != http.StatusForbidden {
				t.Fatalf("%s: %d %s, want 403", role, code, errCode)
			}
		})
	}
	t.Run("API key", func(t *testing.T) {
		h, tn, m := newStepUpRouteHarness(t)
		auth := func(next http.Handler) http.Handler { return h.jwtAuth(asAPIKey(next)) }
		if code, errCode := h.call(h.mux(t, auth, tn, m), keyCheckRoute); code != http.StatusForbidden {
			t.Fatalf("API key: %d %s, want 403", code, errCode)
		}
	})
	t.Run("AI connection", func(t *testing.T) {
		h, tn, m := newStepUpRouteHarness(t)
		// An owner's AI connection: the person's own role, through an application.
		auth := func(next http.Handler) http.Handler {
			return h.jwtAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := middleware.WithRightsOfNow(r.Context(), &mcpoauthapp.Principal{
					TenantID: tn.ID().String(), UserID: m.UserID().String(), Owner: true, Admin: true,
				})
				// A connection has no sign-in session to prove again.
				ctx = context.WithValue(ctx, middleware.SessionIDKey, "")
				next.ServeHTTP(w, r.WithContext(ctx))
			}))
		}
		if code, errCode := h.call(h.mux(t, auth, tn, m), keyCheckRoute); code != http.StatusForbidden {
			t.Fatalf("AI connection: %d %s, want 403", code, errCode)
		}
	})
}

func TestKeyCheckNeedsStepUp(t *testing.T) {
	withStepUpChecker(t, steppedUpAt(time.Now().Add(-time.Hour)))
	h, tn, m := newStepUpRouteHarness(t)
	code, errCode := h.call(h.mux(t, h.jwtAuth, tn, m), keyCheckRoute)
	if code != http.StatusForbidden || errCode != "STEP_UP_REQUIRED" {
		t.Fatalf("stale sign-in: %d %s, want 403 STEP_UP_REQUIRED", code, errCode)
	}
}
