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
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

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
