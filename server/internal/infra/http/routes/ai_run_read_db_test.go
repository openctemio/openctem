package routes

// Who may read an AI agent's run (GET /ai/runs/{id}, GET
// /findings/{id}/ai/runs): whoever may open its finding, but not the client of its
// campaign, as with the team's comments; nobody else. The
// routes run as registered, with the real service, enforcer and repositories,
// and without the guard on /findings/{id}/, so the service itself decides.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aianalysis"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// noTenantMiddlewares leaves out the tenant chain for one test, which signs its
// people in itself.
func noTenantMiddlewares(t *testing.T) {
	t.Helper()
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware, dataScopeGuardMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
		dataScopeGuardMiddleware = saved[6]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil
	dataScopeGuardMiddleware = nil
}

func TestAIRun_ReadableLikeItsFinding_DB(t *testing.T) {
	noTenantMiddlewares(t)
	h := newCampaignHarness(t)
	h.exec(`UPDATE tenant_members SET role = 'admin' WHERE tenant_id = $1 AND user_id = $2`, h.tenant.String(), h.admin.String())
	db := &postgres.DB{DB: h.db}
	enforcer := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, logger.NewNop())
	tenants := postgres.NewTenantRepository(db)
	enforcer.SetAdminLookup(func(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
		m, err := tenants.GetMembership(ctx, userID, tenantID)
		if err != nil {
			return false, err
		}
		return m.IsOwner() || m.IsAdmin(), nil
	})
	repo := postgres.NewAIAnalysisRepository(db)
	svc := aianalysis.New(repo, repo, nil, enforcer, nil, nil, logger.NewNop())

	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := r.Header.Get("X-Test-User")
			ctx := context.WithValue(r.Context(), middleware.UserIDKey, user)
			ctx = context.WithValue(ctx, middleware.TenantIDKey, h.tenant.String())
			ctx = context.WithValue(ctx, middleware.IsAdminKey, user == h.admin.String())
			ctx = context.WithValue(ctx, middleware.PermissionsKey,
				[]string{permission.FindingsRead.String(), permission.AITriageRead.String()})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	pass := func(next http.Handler) http.Handler { return next }
	router := infrahttp.NewChiRouter()
	letEverybodyUseAI(t)
	registerAIAnalysisRoutes(router, handler.NewAIAnalysisHandler(svc, logger.NewNop()), auth, nil, pass, nil)
	mux := router.(interface{ Handler() http.Handler }).Handler()
	get := func(user shared.ID, path string) (int, string) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", user.String())
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	runOf := func(finding shared.ID) string {
		now := time.Now().UTC()
		run := &aidom.Run{ID: shared.NewID(), TenantID: h.tenant, UseCase: aidom.UseCaseTriage, Kind: "triage.v1",
			SubjectType: aidom.SubjectFinding, SubjectID: finding, Executor: aidom.ExecutorBuiltin,
			Status: aidom.RunCompleted, DataClass: aidom.DataClassInternal, Trigger: aidom.TriggerOnDemand,
			TriggeredBy: &h.lead, StartedAt: &now}
		if err := repo.CreateRun(context.Background(), run); err != nil {
			t.Fatalf("store a run: %v", err)
		}
		return run.ID.String()
	}

	_, unknown := get(h.outsider, "/api/v1/ai/runs/"+shared.NewID().String())
	for _, tc := range []struct {
		name    string
		finding shared.ID
		readers map[string]shared.ID
		refused map[string]shared.ID
	}{
		{"a published campaign finding", h.published,
			map[string]shared.ID{"lead": h.lead, "administrator": h.admin},
			map[string]shared.ID{"client": h.client, "member outside the campaign": h.outsider}},
		{"an unpublished campaign finding", h.unpublished,
			map[string]shared.ID{"lead": h.lead, "administrator": h.admin},
			map[string]shared.ID{"client": h.client, "member outside the campaign": h.outsider}},
		{"a pentest finding without a campaign", h.noCampaign,
			map[string]shared.ID{"administrator": h.admin},
			map[string]shared.ID{"lead": h.lead, "client": h.client, "member": h.outsider}},
		{"any other finding", h.genericFinding,
			map[string]shared.ID{"member": h.outsider, "lead": h.lead, "administrator": h.admin}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runOf(tc.finding)
			byID, list := "/api/v1/ai/runs/"+run, "/api/v1/findings/"+tc.finding.String()+"/ai/runs"
			for who, user := range tc.readers {
				for _, path := range []string{byID, list} {
					if code, body := get(user, path); code != http.StatusOK || !strings.Contains(body, run) {
						t.Errorf("%s reads %s: %d %s, want the run", who, path, code, body)
					}
				}
			}
			for who, user := range tc.refused {
				if code, body := get(user, byID); code != http.StatusNotFound || body != unknown {
					t.Errorf("%s reads the run: %d %s, want the 404 of an unknown run", who, code, body)
				}
				if code, body := get(user, list); code != http.StatusNotFound {
					t.Errorf("%s lists the finding's runs: %d %s, want 404", who, code, body)
				}
			}
		})
	}
}
