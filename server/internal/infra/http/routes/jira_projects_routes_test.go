package routes

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/jira"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// projectSite is the Jira client of one connection; it counts the reads.
type projectSite struct {
	jira.Client
	projects []jira.ProjectRef
	err      error
	asked    int
}

func (s *projectSite) ListProjects(context.Context) ([]jira.ProjectRef, error) {
	s.asked++
	return s.projects, s.err
}

type tenantConnection struct{ tenant, id shared.ID }

// projectSites resolves connections by organization and id, like the real
// resolver; the default connection of every organization is first.
type projectSites struct {
	first *projectSite
	byID  map[tenantConnection]*projectSite
}

func (r *projectSites) Resolve(context.Context, shared.ID) (jira.Client, error) { return r.first, nil }

func (r *projectSites) ResolveByID(_ context.Context, tenantID, id shared.ID) (jira.Client, error) {
	if c, ok := r.byID[tenantConnection{tenantID, id}]; ok {
		return c, nil
	}
	return nil, jira.ErrNoTicketingIntegration
}

func jiraProjectsMux(t *testing.T, sites *projectSites) http.Handler {
	t.Helper()
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), middleware.IsAdminKey, false)
			ctx = context.WithValue(ctx, middleware.UserIDKey, "u1")
			ctx = context.WithValue(ctx, middleware.TenantIDKey, r.Header.Get("X-Test-Tenant"))
			ctx = context.WithValue(ctx, middleware.PermissionsKey, strings.Split(r.Header.Get("X-Test-Perms"), ","))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	log := logger.NewNop()
	svc := jira.NewSyncService(nil, nil, log)
	svc.SetClientResolver(sites)
	pass := Middleware(func(next http.Handler) http.Handler { return next })
	router := infrahttp.NewChiRouter()
	registerIntegrationRoutes(router, handler.NewIntegrationHandler(nil, validator.New(), log),
		handler.NewJiraWebhookHandler(svc, validator.New(), log), nil, auth, nil, pass, nil, nil, nil, nil)
	return router.(interface{ Handler() http.Handler }).Handler()
}

func getJiraProjects(mux http.Handler, tenant shared.ID, perm permission.Permission, connection string) (int, string) {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/integrations/"+connection+"/jira/projects", nil)
	req.Header.Set("X-Test-Tenant", tenant.String())
	req.Header.Set("X-Test-Perms", perm.String())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// The projects of a named connection come from its own site only. A
// connection of another organization, an unknown or malformed id, and a
// connection that is not connected are all not found, and no site is asked.
func TestJiraProjects_OfOneConnection(t *testing.T) {
	tenantA, tenantB := shared.NewID(), shared.NewID()
	first, second, other := shared.NewID(), shared.NewID(), shared.NewID()
	siteOne := &projectSite{projects: []jira.ProjectRef{{ID: "1", Key: "ONE", Name: "First"}}}
	siteTwo := &projectSite{projects: []jira.ProjectRef{{ID: "2", Key: "TWO", Name: "Second"}}}
	siteB := &projectSite{projects: []jira.ProjectRef{{ID: "3", Key: "SECRETB", Name: "Other"}}}
	mux := jiraProjectsMux(t, &projectSites{first: siteOne, byID: map[tenantConnection]*projectSite{
		{tenantA, first}: siteOne, {tenantA, second}: siteTwo, {tenantB, other}: siteB,
	}})

	code, body := getJiraProjects(mux, tenantA, permission.IntegrationsRead, second.String())
	if code != http.StatusOK || !strings.Contains(body, `"TWO"`) || strings.Contains(body, `"ONE"`) {
		t.Fatalf("projects of the second connection = %d %s", code, body)
	}
	if siteOne.asked != 0 || siteTwo.asked != 1 {
		t.Fatalf("asked the default site %d times and the named one %d times, want 0 and 1", siteOne.asked, siteTwo.asked)
	}
	for name, id := range map[string]string{
		"another organization's": other.String(), "unknown": shared.NewID().String(), "malformed": "nope",
	} {
		if code, body := getJiraProjects(mux, tenantA, permission.IntegrationsRead, id); code != http.StatusNotFound || strings.Contains(body, "SECRETB") {
			t.Errorf("%s connection = %d %s, want 404", name, code, body)
		}
	}
	if siteB.asked != 0 || siteOne.asked != 0 {
		t.Fatal("a refused request reached a Jira site")
	}
	if code, _ := getJiraProjects(mux, tenantA, permission.FindingsWrite, second.String()); code != http.StatusForbidden {
		t.Errorf("without integrations:read = %d, want 403", code)
	}
}

// A connection without visible projects answers an empty list, and Jira's
// own error text never leaves the platform.
func TestJiraProjects_TrackerFailure(t *testing.T) {
	tenant, empty, broken := shared.NewID(), shared.NewID(), shared.NewID()
	mux := jiraProjectsMux(t, &projectSites{byID: map[tenantConnection]*projectSite{
		{tenant, empty}: {}, {tenant, broken}: {err: errors.New("jira says: internal detail")},
	}})
	if code, body := getJiraProjects(mux, tenant, permission.IntegrationsRead, empty.String()); code != http.StatusOK || !strings.Contains(body, `"projects":[]`) {
		t.Errorf("no projects = %d %s, want an empty list", code, body)
	}
	if code, body := getJiraProjects(mux, tenant, permission.IntegrationsRead, broken.String()); code != http.StatusBadGateway || strings.Contains(body, "internal detail") {
		t.Errorf("tracker failure = %d %s, want 502 without the tracker's text", code, body)
	}
}
