package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	moduleapp "github.com/openctemio/openctem/server/internal/app/module"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The bootstrap carries the time zone of the session's organization to every
// member (due dates read in it), and nothing else of the general settings.
func TestBootstrap_TimeZone_DB(t *testing.T) {
	h := newDSHarness(t)
	db, log := &postgres.DB{DB: h.db}, logger.NewNop()
	other := shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'other', $2)`, other.String(), "tz-"+other.String())
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'owner')`, h.owner.String(), other.String())
	set := `UPDATE tenants SET settings = jsonb_build_object('general', jsonb_build_object('timezone', $2::text, 'website', 'https://example.test')) WHERE id = $1`
	h.exec(set, h.tenant.String(), "Asia/Ho_Chi_Minh")
	h.exec(set, other.String(), "Europe/Berlin")

	cache := emptyRedis(t)
	version := accesscontrol.NewPermissionVersionService(cache, log)
	perms, err := accesscontrol.NewPermissionCacheService(cache, postgres.NewRoleRepository(db), version, log)
	if err != nil {
		t.Fatal(err)
	}
	boot := handler.NewBootstrapHandler(perms, version,
		moduleapp.NewModuleService(postgres.NewModuleRepository(db), log),
		tenantapp.NewTenantService(postgres.NewTenantRepository(db), log), log)
	router := infrahttp.NewChiRouter()
	registerBootstrapRoutes(router, boot, h.dsAuth, nil)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)

	check := func(when string, org, user shared.ID, want string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/api/v1/me/bootstrap/", nil)
		req.Header.Set("X-Test-Tenant", org.String())
		req.Header.Set("X-Test-User", user.String())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var body map[string]json.RawMessage
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d (%v)", when, resp.StatusCode, err)
		}
		if got := string(body["time_zone"]); got != `"`+want+`"` {
			t.Errorf("%s: time_zone = %s, want %s", when, got, want)
		}
		for _, k := range []string{"general", "settings", "website"} {
			if _, ok := body[k]; ok {
				t.Errorf("%s: the bootstrap carries %q", when, k)
			}
		}
	}

	check("a member without a role", h.tenant, h.memberA, "Asia/Ho_Chi_Minh")
	check("the session of another organization", other, h.owner, "Europe/Berlin")
}
