package routes

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type askedAccess struct {
	tenant shared.ID
	people shared.ID
	rule   tenantdom.SecuritySettings
}

func (a *askedAccess) CountWithoutFactor(_ context.Context, id shared.ID, sec tenantdom.SecuritySettings) (int, int, error) {
	a.tenant, a.rule = id, sec
	return 3, 2, nil
}

func (a *askedAccess) PeopleUnderRule(_ context.Context, id shared.ID, _ tenantdom.SecuritySettings) (*tenantdom.TwoFactorPeople, []string, error) {
	a.people = id
	return &tenantdom.TwoFactorPeople{Covered: 9, SetUp: 4, ByProvider: 2, ToDo: 3, Cannot: 1}, nil, nil
}

func (*askedAccess) RuleRefusesSession(context.Context, string, shared.ID, tenantdom.SecuritySettings) (bool, error) {
	return true, nil
}

func (*askedAccess) EndWithoutFactor(context.Context, shared.ID, shared.ID, tenantdom.SecuritySettings, bool) (int, int, error) {
	panic("the count must not end anything")
}

// What a two-factor rule would end is shown to the organization's owner only,
// for the organization of the credential, whatever the request names.
func TestTwoFactorImpactRoute_OwnerOfTheTokenTenant(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set to a test database; skipping two-factor impact authz DB test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	own, other := shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{own, other} {
		if _, err := db.ExecContext(context.Background(), `INSERT INTO tenants (id, name, slug) VALUES ($1, 'impact', $2)`, id.String(), "impact-"+id.String()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String()) })
	}
	asked := &askedAccess{}
	svc := tenantapp.NewTenantService(postgres.NewTenantRepository(&postgres.DB{DB: db}), logger.NewNop())
	svc.SetFactorAccess(asked)
	router := infrahttp.NewChiRouter()
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), middleware.UserIDKey, shared.NewID().String())
			ctx = context.WithValue(ctx, middleware.TenantIDKey, own.String())
			role := r.Header.Get("X-Test-Role")
			ctx = context.WithValue(ctx, middleware.RoleKey, role)
			ctx = context.WithValue(ctx, middleware.IsAdminKey, role == "owner" || role == "admin")
			ctx = context.WithValue(ctx, middleware.PermissionsKey, []string{"settings:read"})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	registerTwoFactorImpactRoute(router, handler.NewTenantHandler(svc, validator.New(), logger.NewNop()), Middleware(auth), nil)
	get := func(role string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/organization/settings/security/two-factor-impact?mfa_required=true&tenant_id="+other.String(), nil)
		r.Header.Set("X-Test-Role", role)
		w := httptest.NewRecorder()
		router.(interface{ Handler() http.Handler }).Handler().ServeHTTP(w, r)
		return w
	}
	for _, role := range []string{"admin", "member", "viewer", ""} {
		if w := get(role); w.Code != http.StatusForbidden || !asked.tenant.IsZero() || !asked.people.IsZero() {
			t.Errorf("%q: %d %s, want 403 and nothing counted", role, w.Code, w.Body)
		}
	}
	w := get("owner")
	var got handler.TwoFactorImpactResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || got.Connections != 3 || got.APIKeys != 2 {
		t.Fatalf("owner: %d %s", w.Code, w.Body)
	}
	want := tenantdom.TwoFactorPeople{Covered: 9, SetUp: 4, ByProvider: 2, ToDo: 3, Cannot: 1, YouToDo: true}
	if got.People == nil || *got.People != want || asked.people != own {
		t.Errorf("people %+v of %s, want %+v of the credential's organization", got.People, asked.people, want)
	}
	if asked.tenant != own || !asked.rule.MFARequired {
		t.Errorf("counted %s with %+v, want the credential's organization %s", asked.tenant, asked.rule, own)
	}
}
