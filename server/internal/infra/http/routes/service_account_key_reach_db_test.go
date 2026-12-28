package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/app/apikey"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// Who may make a key of a service account may ask what it would read, nobody
// else: one of the two permissions is not enough.
func TestServiceAccountKeyReach_NeedsBothPermissions(t *testing.T) {
	for _, tc := range []struct {
		name  string
		perms []string
		want  int
	}{
		{"both", []string{"service_accounts:manage", "integrations:api_keys:write"}, http.StatusServiceUnavailable}, // the handler has no key service here
		{"only the accounts", []string{"service_accounts:manage", "integrations:api_keys:read"}, http.StatusForbidden},
		{"only the keys", []string{"integrations:api_keys:write", "team:members:read"}, http.StatusForbidden},
		{"none", nil, http.StatusForbidden},
	} {
		auth := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c := context.WithValue(r.Context(), middleware.TenantIDKey, shared.NewID().String())
				c = context.WithValue(c, middleware.UserIDKey, shared.NewID().String())
				c = context.WithValue(c, middleware.PermissionsKey, tc.perms)
				next.ServeHTTP(w, r.WithContext(c))
			})
		}
		router := infrahttp.NewChiRouter()
		registerServiceAccountRoutes(router, &handler.ServiceAccountHandler{}, auth, nil)
		rec := httptest.NewRecorder()
		router.(interface{ Handler() http.Handler }).Handler().ServeHTTP(rec,
			httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/service-accounts/"+shared.NewID().String()+"/api-keys/reach", nil))
		if rec.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
	}
}

// The question asked before a key of a service account is made: the number is
// the account's, not the caller's, and nothing is said about a person or about
// an account of another organization.
func TestServiceAccountKeyReach_DB(t *testing.T) {
	h := newGRBHarness(t)
	db := &postgres.DB{DB: h.db}
	svc := accesscontrol.NewServiceAccountService(postgres.NewServiceAccountRepository(db), nil, logger.NewNop())
	keys := apikey.NewService(postgres.NewAPIKeyRepository(db), "test-pepper", logger.NewNop())
	keys.SetReachCounter(postgres.NewDataScopeRepository(db))
	r := chi.NewRouter()
	r.Get("/{id}/api-keys/reach", handler.NewServiceAccountHandler(svc, keys, validator.New(), logger.NewNop()).KeyReach)

	account, err := svc.Create(context.Background(), accesscontrol.CreateServiceAccountInput{Name: "reach bridge"}, h.actx(h.owner))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(tenant, id shared.ID) (int, *int) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/"+id.String()+"/api-keys/reach", nil)
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenant.String())
		c = context.WithValue(c, middleware.UserIDKey, h.lead.String())
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(c))
		var got struct {
			VisibleAssets *int `json:"visible_assets"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		return w.Code, got.VisibleAssets
	}
	sees := func(user shared.ID, name string) {
		id := shared.NewID()
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`,
			id.String(), h.tenant.String(), name)
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			user.String(), h.tenant.String(), id.String())
	}

	// What the caller sees does not count.
	sees(h.lead, "sa-reach-caller.example.com")
	if code, n := ask(h.tenant, account.ID); code != http.StatusOK || n == nil || *n != 0 {
		t.Errorf("an account without a team: %d %v, want 200 and 0", code, n)
	}
	sees(account.ID, "sa-reach-1.example.com")
	sees(account.ID, "sa-reach-2.example.com")
	if code, n := ask(h.tenant, account.ID); code != http.StatusOK || n == nil || *n != 2 {
		t.Errorf("an account that sees two assets: %d %v", code, n)
	}

	for name, x := range map[string]struct{ tenant, id shared.ID }{
		"another organization": {h.other, account.ID},
		"a person":             {h.tenant, h.lead},
		"an unknown id":        {h.tenant, shared.NewID()},
	} {
		if code, n := ask(x.tenant, x.id); code != http.StatusNotFound || n != nil {
			t.Errorf("%s: %d %v, want 404 and no number", name, code, n)
		}
	}
}
