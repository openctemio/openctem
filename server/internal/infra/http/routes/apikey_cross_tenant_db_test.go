package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// An API key id is reachable only from its own organization, and a service
// account's key routes reach only that account's keys. The tenant comes from
// the caller's token; an administrator of another organization who knows the
// id gets 404 on GET, revoke and DELETE /api-keys/{id}, and DELETE
// /service-accounts/{a}/api-keys/{key} with a key of another account (same
// organization) or from another organization is 404 too. The key stays
// active in every case. Requires DATABASE_URL.
func TestAPIKeys_IDsOfAnotherOrganizationOrAccountAreNotFound_DB(t *testing.T) {
	h := newGRBHarness(t)
	log := logger.NewNop()
	db := &postgres.DB{DB: h.db}
	keys := apikey.NewService(postgres.NewAPIKeyRepository(db), "test-pepper", log)

	personKey := h.apiKey(h.tenant, h.admin, "admin-key", "active", 24*time.Hour)
	saA := h.newServiceAccount(h.tenant, "Bridge A")
	saB := h.newServiceAccount(h.tenant, "Bridge B")
	keyA := h.apiKey(h.tenant, saA, "bridge-a-key", "active", 24*time.Hour)
	keyB := h.apiKey(h.tenant, saB, "bridge-b-key", "active", 24*time.Hour)
	otherAdmin := h.user(h.other, "internal", "")

	status := func(id string) string {
		t.Helper()
		var s string
		if err := h.db.QueryRowContext(context.Background(), `SELECT status FROM api_keys WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatalf("key %s: %v", id, err)
		}
		return s
	}
	serve := func(r http.Handler, tenant, user shared.ID, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
		ctx := context.WithValue(req.Context(), middleware.TenantIDKey, tenant.String())
		ctx = context.WithValue(ctx, middleware.UserIDKey, user.String())
		ctx = context.WithValue(ctx, middleware.IsAdminKey, true)
		ctx = context.WithValue(ctx, middleware.PermissionsKey, []string{
			"integrations:api_keys:read", "integrations:api_keys:write", "integrations:api_keys:delete",
			"service_accounts:manage", "team:members:read",
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(ctx))
		return w
	}

	// /api/v1/api-keys/{id}
	ak := handler.NewAPIKeyHandler(keys, validator.New(), log)
	keyRouter := chi.NewRouter()
	keyRouter.Get("/{id}", ak.Get)
	keyRouter.Post("/{id}/revoke", ak.Revoke)
	keyRouter.Delete("/{id}", ak.Delete)

	if w := serve(keyRouter, h.tenant, h.admin, http.MethodGet, "/"+personKey, ""); w.Code != http.StatusOK {
		t.Fatalf("own get: %d %s", w.Code, w.Body)
	}
	if w := serve(keyRouter, h.other, otherAdmin, http.MethodGet, "/"+personKey, ""); w.Code != http.StatusNotFound {
		t.Errorf("get from another organization: %d %s", w.Code, w.Body)
	}
	if w := serve(keyRouter, h.other, otherAdmin, http.MethodPost, "/"+personKey+"/revoke", `{}`); w.Code != http.StatusNotFound {
		t.Errorf("revoke from another organization: %d %s", w.Code, w.Body)
	}
	if w := serve(keyRouter, h.other, otherAdmin, http.MethodDelete, "/"+personKey, ""); w.Code != http.StatusNotFound {
		t.Errorf("delete from another organization: %d %s", w.Code, w.Body)
	}
	if s := status(personKey); s != "active" {
		t.Fatalf("another organization changed the key to %q", s)
	}

	// /api/v1/service-accounts/{id}/api-keys/{key_id}
	sa := handler.NewServiceAccountHandler(
		accesscontrol.NewServiceAccountService(postgres.NewServiceAccountRepository(db), nil, log), keys, validator.New(), log)
	saRouter := chi.NewRouter()
	saRouter.Delete("/{id}/api-keys/{key_id}", sa.DeleteKey)

	if w := serve(saRouter, h.tenant, h.admin, http.MethodDelete, "/"+saA.String()+"/api-keys/"+keyB, ""); w.Code != http.StatusNotFound {
		t.Errorf("deleted account B's key through account A: %d %s", w.Code, w.Body)
	}
	if w := serve(saRouter, h.other, otherAdmin, http.MethodDelete, "/"+saA.String()+"/api-keys/"+keyA, ""); w.Code != http.StatusNotFound {
		t.Errorf("deleted account A's key from another organization: %d %s", w.Code, w.Body)
	}
	if s := status(keyA); s != "active" {
		t.Fatalf("account A's key changed to %q", s)
	}
	if s := status(keyB); s != "active" {
		t.Fatalf("account B's key changed to %q", s)
	}
	// The account's own key is deletable (the route works).
	if w := serve(saRouter, h.tenant, h.admin, http.MethodDelete, "/"+saA.String()+"/api-keys/"+keyA, ""); w.Code != http.StatusNoContent {
		t.Fatalf("own delete: %d %s", w.Code, w.Body)
	}
}
