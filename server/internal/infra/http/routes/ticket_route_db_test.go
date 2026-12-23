package routes

// Ticket routes over the real routes, middleware chain, handlers, service,
// repository and a migrated database:
//   - reading the table needs integrations:read, replacing it
//     integrations:manage; a route naming another tenant's integration is
//     refused and nothing is stored; a stale revision is 409;
//   - a finding's route follows its data scope (404 out of scope or of
//     another tenant); testing draft routes also needs integrations:manage;
//   - a create follows the matched route; a never route sends nothing;
//   - deleting a route's integration keeps the route without one, and a
//     finding it matches is refused (never sent to another destination);
//   - asset facts read the asset's groups and owner teams of its own tenant.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/jira"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type routeHarness struct {
	policyHarness
	routes *postgres.TicketRouteRepository
}

// newRouteHarness serves a caller who signed in a moment ago; recent replaces
// that (nil: keep it) and the organization then asks for a recent sign-in.
func newRouteHarness(t *testing.T, recent ...middleware.RecentAuthChecker) *routeHarness {
	t.Helper()
	withStepUpChecker(t, alwaysSteppedUp{})
	if len(recent) > 0 {
		stepUpChecker, stepUpPolicies = recent[0], askSensitive{}
	}
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set to a test database; skipping ticket route DB test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Skipf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	h := &routeHarness{policyHarness: policyHarness{egressHarness: egressHarness{t: t, db: db, tracker: &egressTracker{}}}}
	h.seed()
	h.intA, h.intB = shared.NewID(), shared.NewID()
	for _, in := range []struct{ id, tenant shared.ID }{{h.intA, h.tenantA}, {h.intB, h.tenantB}} {
		h.exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, status)
			VALUES ($1, $2, $3, 'ticketing', 'jira', 'connected')`, in.id.String(), in.tenant.String(), "jira-"+in.id.String())
	}
	pg := &postgres.DB{DB: db}
	log := logger.NewNop()
	enforcer := datascope.New(postgres.NewDataScopeRepository(pg),
		func(ctx context.Context) datascope.Caller {
			return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
		}, log)
	prevGuard := dataScopeGuardMiddleware
	dataScopeGuardMiddleware = middleware.DataScopeGuard(enforcer)
	t.Cleanup(func() { dataScopeGuardMiddleware = prevGuard })

	h.pt = &policyTracker{intg: h.intA}
	h.routes = postgres.NewTicketRouteRepository(pg)
	svc := jira.NewSyncService(postgres.NewFindingRepository(pg), h.pt, log)
	svc.SetTicketRoutes(h.routes)
	rs := jira.NewRouteService(h.routes, postgres.NewIntegrationRepository(pg), nil, svc)
	jh := handler.NewJiraWebhookHandler(svc, validator.New(), log)
	jh.SetTicketRoutes(rs)
	tm := handler.NewTicketMappingHandler(nil, nil, log)
	tm.SetTicketRoutes(rs)
	passThrough := Middleware(func(next http.Handler) http.Handler { return next })
	router := infrahttp.NewChiRouter()
	registerVulnerabilityRoutes(router, nil, nil, jh, nil, Middleware(h.auth), nil)
	registerIntegrationRoutes(router, handler.NewIntegrationHandler(nil, validator.New(), log), nil, nil, Middleware(h.auth), nil, passThrough, nil, nil, tm, nil)
	h.srv = httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(h.srv.Close)
	return h
}

// askSensitive is an organization that asks for a recent sign-in on
// sensitive actions.
type askSensitive struct{}

func (askSensitive) StepUpPolicy(context.Context, string) (stepup.Policy, error) {
	p := stepup.DefaultPolicy()
	p.Sensitive = stepup.Rule{Mode: stepup.ModeWindow, Window: stepup.Window10m}
	return p, nil
}

func routeBody(revision int64, routes string) string {
	return fmt.Sprintf(`{"revision":%d,"routes":[%s]}`, revision, routes)
}

func routeJSON(name string, intg shared.ID, project, extra string) string {
	return fmt.Sprintf(`{"name":%q,"enabled":true,"kind":"finding","mode":"suggest","conditions":{%s},"destination":{"integration_id":%q,"project_key":%q}}`,
		name, extra, intg.String(), project)
}

var (
	trRead   = []permission.Permission{permission.IntegrationsRead}                                                         //nolint:gochecknoglobals // fixture
	trManage = []permission.Permission{permission.IntegrationsRead, permission.IntegrationsManage}                          //nolint:gochecknoglobals // fixture
	trFind   = []permission.Permission{permission.FindingsRead, permission.FindingsWrite}                                   //nolint:gochecknoglobals // fixture
	trTest   = []permission.Permission{permission.FindingsRead, permission.IntegrationsRead, permission.IntegrationsManage} //nolint:gochecknoglobals // fixture
)

func TestTicketRoutes_TableAuthzTenantAndRevision(t *testing.T) {
	h := newRouteHarness(t)
	const path = "/api/v1/integrations/ticket-routes"

	if status, _ := h.do(http.MethodGet, trFind, path, ""); status != http.StatusForbidden {
		t.Fatalf("GET without integrations:read = %d, want 403", status)
	}
	status, body := h.do(http.MethodGet, trRead, path, "")
	if status != http.StatusOK || !strings.Contains(body, `"imported":true`) {
		t.Fatalf("GET = %d %s", status, body)
	}
	valid := routeBody(0, routeJSON("dast", h.intA, "SEC", `"source":["dast"]`))
	if status, _ := h.do(http.MethodPut, trRead, path, valid); status != http.StatusForbidden {
		t.Fatalf("PUT without integrations:manage = %d, want 403", status)
	}
	// Another tenant's integration: refused, nothing stored.
	if status, body := h.do(http.MethodPut, trManage, path, routeBody(0, routeJSON("x", h.intB, "SEC", ""))); status != http.StatusBadRequest {
		t.Fatalf("PUT naming tenant B's integration = %d %s, want 400", status, body)
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM ticket_route_sets WHERE tenant_id = $1`, h.tenantA.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a refused table was stored (%d, %v)", n, err)
	}
	status, body = h.do(http.MethodPut, trManage, path, valid)
	if status != http.StatusOK || !strings.Contains(body, `"revision":1`) {
		t.Fatalf("PUT = %d %s", status, body)
	}
	if status, _ := h.do(http.MethodPut, trManage, path, valid); status != http.StatusConflict {
		t.Fatalf("PUT with a stale revision = %d, want 409", status)
	}
	// Tenant B has no table: tenant A's rows are never read for it.
	set, err := h.routes.Get(context.Background(), h.tenantB)
	if err != nil || set.Saved() || len(set.Routes) != 0 {
		t.Fatalf("tenant B sees %+v (%v)", set, err)
	}
}

// The table decides where tickets and their content go, like the routing of a
// connection: the same recent sign-in is asked, and nothing is stored without.
func TestTicketRoutes_SaveNeedsRecentSignIn(t *testing.T) {
	h := newRouteHarness(t, steppedUpAt(time.Now().Add(-24*time.Hour)))
	const path = "/api/v1/integrations/ticket-routes"
	status, body := h.do(http.MethodPut, trManage, path, routeBody(0, routeJSON("dast", h.intA, "SEC", "")))
	if status != http.StatusForbidden || !strings.Contains(body, string(middleware.CodeStepUpRequired)) {
		t.Fatalf("PUT without a recent sign-in = %d %s, want 403 %s", status, body, middleware.CodeStepUpRequired)
	}
	set, err := h.routes.Get(context.Background(), h.tenantA)
	if err != nil || set.Saved() {
		t.Fatalf("a refused table was stored: %+v (%v)", set, err)
	}
	if status, _ := h.do(http.MethodGet, trRead, path, ""); status != http.StatusOK {
		t.Fatalf("GET = %d, want 200: reading asks no sign-in", status)
	}
}

func TestTicketRoutes_FindingRouteScopeAndCreate(t *testing.T) {
	h := newRouteHarness(t)
	put := func(rev int64, routes string) {
		t.Helper()
		if status, body := h.do(http.MethodPut, trManage, "/api/v1/integrations/ticket-routes", routeBody(rev, routes)); status != http.StatusOK {
			t.Fatalf("PUT = %d %s", status, body)
		}
	}
	put(0, routeJSON("dast", h.intA, "DAST", `"source":["dast"],"severity":["high"]`))

	status, body := h.do(http.MethodGet, trFind, "/api/v1/findings/"+h.inScope.String()+"/ticket-route", "")
	if status != http.StatusOK {
		t.Fatalf("finding route = %d %s", status, body)
	}
	var ex jira.Explanation
	if err := json.Unmarshal([]byte(body), &ex); err != nil {
		t.Fatal(err)
	}
	if ex.Source != "route" || ex.Position != 1 || ex.Dest == nil || ex.Dest.ProjectKey != "DAST" {
		t.Fatalf("explanation = %+v", ex)
	}
	for name, id := range map[string]shared.ID{"out of scope": h.outOfScope, "other tenant": h.other} {
		if status, _ := h.do(http.MethodGet, trFind, "/api/v1/findings/"+id.String()+"/ticket-route", ""); status != http.StatusNotFound {
			t.Fatalf("%s finding route = %d, want 404", name, status)
		}
		if status, _ := h.do(http.MethodPost, trTest, "/api/v1/findings/"+id.String()+"/ticket-route/test", `{"routes":[]}`); status != http.StatusNotFound {
			t.Fatalf("%s route test = %d, want 404", name, status)
		}
	}
	if status, _ := h.do(http.MethodPost, trFind, "/api/v1/findings/"+h.inScope.String()+"/ticket-route/test", `{"routes":[]}`); status != http.StatusForbidden {
		t.Fatalf("route test without integrations:manage = %d, want 403", status)
	}
	status, body = h.do(http.MethodPost, trTest, "/api/v1/findings/"+h.inScope.String()+"/ticket-route/test",
		`{"routes":[`+routeJSON("other", h.intA, "OTHER", `"tool":["NUCLEI"]`)+`]}`)
	if status != http.StatusOK || !strings.Contains(body, `"project_key":"OTHER"`) {
		t.Fatalf("draft test = %d %s", status, body)
	}

	// A create follows the route.
	status, body = h.do(http.MethodPost, trFind, "/api/v1/findings/"+h.inScope.String()+"/create-ticket", `{}`)
	if status != http.StatusCreated || !strings.Contains(body, "DAST-1") {
		t.Fatalf("create = %d %s", status, body)
	}

	// A never route: the person's create without a project sends nothing.
	h.exec(`UPDATE findings SET work_item_uris = '{}' WHERE id = $1`, h.inScope.String())
	h.exec(`DELETE FROM ticket_links WHERE finding_id = $1`, h.inScope.String())
	put(1, `{"name":"noise","enabled":true,"kind":"finding","mode":"never","conditions":{"tool":["nuclei"]}}`)
	before := atomic.LoadInt32(&h.pt.creates)
	if status, body := h.do(http.MethodPost, trFind, "/api/v1/findings/"+h.inScope.String()+"/create-ticket", `{}`); status != http.StatusBadRequest {
		t.Fatalf("create on a never route = %d %s, want 400", status, body)
	}
	if atomic.LoadInt32(&h.pt.creates) != before {
		t.Fatal("a never route reached the tracker")
	}
}

// Deleting an integration keeps its routes without one; a finding they
// match is refused instead of going to the next route.
func TestTicketRoutes_IntegrationDeletedFailsClosed(t *testing.T) {
	h := newRouteHarness(t)
	other := shared.NewID()
	h.exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, status)
		VALUES ($1, $2, 'sub', 'ticketing', 'jira', 'connected')`, other.String(), h.tenantA.String())
	body := routeBody(0, routeJSON("dast", other, "SUB", `"source":["dast"]`)+","+routeJSON("all", h.intA, "SEC", ""))
	if status, resp := h.do(http.MethodPut, trManage, "/api/v1/integrations/ticket-routes", body); status != http.StatusOK {
		t.Fatalf("PUT = %d %s", status, resp)
	}
	h.exec(`DELETE FROM integrations WHERE id = $1`, other.String())
	set, err := h.routes.Get(context.Background(), h.tenantA)
	if err != nil || len(set.Routes) != 2 || set.Routes[0].Destination.IntegrationID != nil {
		t.Fatalf("after delete: %+v (%v)", set, err)
	}
	before := atomic.LoadInt32(&h.pt.creates)
	if status, resp := h.do(http.MethodPost, trFind, "/api/v1/findings/"+h.inScope.String()+"/create-ticket", `{}`); status != http.StatusBadRequest {
		t.Fatalf("create = %d %s, want 400", status, resp)
	}
	if atomic.LoadInt32(&h.pt.creates) != before {
		t.Fatal("fell back to the next route's destination")
	}
}

func TestTicketRoutes_AssetFacts(t *testing.T) {
	h := newRouteHarness(t)
	ctx := context.Background()
	groupA, groupB, team, teamB := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'payments')`, groupA.String(), h.tenantA.String())
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'theirs')`, groupB.String(), h.tenantB.String())
	h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, groupA.String(), h.assetA1.String())
	// A forged cross-tenant membership row is never read.
	h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, groupB.String(), h.assetA1.String())
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'appsec', $3)`, team.String(), h.tenantA.String(), "appsec-"+team.String())
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'other', $3)`, teamB.String(), h.tenantB.String(), "other-"+teamB.String())
	h.exec(`INSERT INTO asset_owners (asset_id, group_id) VALUES ($1, $2)`, h.assetA1.String(), team.String())
	// (A cross-tenant owner row is refused by the database itself.)
	if _, err := h.db.ExecContext(context.Background(), `INSERT INTO asset_owners (asset_id, group_id) VALUES ($1, $2)`, h.assetA1.String(), teamB.String()); err == nil {
		t.Fatal("a cross-tenant owner row was accepted")
	}

	f, err := h.routes.AssetFacts(ctx, h.tenantA, h.assetA1)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != "domain" || len(f.GroupIDs) != 1 || f.GroupIDs[0] != groupA.String() || len(f.OwnerIDs) != 1 || f.OwnerIDs[0] != team.String() {
		t.Fatalf("facts = %+v", f)
	}
	if _, err := h.routes.AssetFacts(ctx, h.tenantB, h.assetA1); err == nil {
		t.Fatal("tenant B read tenant A's asset facts")
	}
}
