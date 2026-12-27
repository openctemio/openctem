package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scangov"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// excludeNamed excludes the assets whose name holds part.
type excludeNamed struct{ part string }

func (e excludeNamed) ExcludedTargets(_ context.Context, _ string, cs []scopeapp.ExclusionCandidate) (map[shared.ID]bool, error) {
	out := map[shared.ID]bool{}
	for _, c := range cs {
		for _, v := range c.Values {
			if strings.Contains(v, e.part) {
				out[c.ID] = true
			}
		}
	}
	return out, nil
}

// openGate confirms every asset; other methods are not reached.
type openGate struct{ scanapp.AttributionGate }

func (openGate) ActiveCheckBlocked(context.Context, shared.ID, []string) (map[string]attribution.State, error) {
	return nil, nil
}
func (openGate) BlockedTargets(context.Context, shared.ID, []string) (map[string]attribution.State, error) {
	return nil, nil
}
func (openGate) TierExceeded(context.Context, shared.ID, []string, scope.Tier) (map[string]*scope.RuleRef, error) {
	return nil, nil
}
func (openGate) UncoveredTargets(context.Context, shared.ID, []string) ([]string, error) {
	return nil, nil
}

type noScopeTargets struct{ actscope.ScopeTargets }

func (noScopeTargets) ListActiveTargets(context.Context, string) ([]*scope.Target, error) {
	return nil, nil
}

type noScopeRoots struct{}

func (noScopeRoots) VerifiedDomainNames(context.Context, shared.ID) ([]string, error) {
	return nil, nil
}

// The previews of a scan name no member of an asset group the reader cannot
// see: not as excluded, not as skipped, not in a warning or refusal. Counts
// stay, and so does what the reader typed.
func TestScanPreviews_FollowTheReadersDataScope_DB(t *testing.T) {
	f := newRunNamesFixture(t)
	db, log := &postgres.DB{DB: f.db}, logger.NewNop()
	mine, other := dsMarkerAssetA, dsMarkerAssetB
	tid := f.tenant.String()
	both, only := shared.NewID().String(), shared.NewID().String()
	for g, names := range map[string][]string{both: {mine, other}, only: {mine}} {
		f.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1::uuid, $2, 'g ' || $1::text)`, g, tid)
		for _, n := range names {
			f.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) SELECT $1, id FROM assets WHERE tenant_id = $2 AND name = $3`, g, tid, n)
		}
	}
	wf := shared.NewID().String()
	f.exec(`INSERT INTO scan_workflows (id, tenant_id, name) VALUES ($1::uuid, $2, 'wf ' || $1::text)`, wf, tid)

	for name, excluded := range map[string]string{"outside asset excluded": other, "outside asset refused": "nothing", "every asset excluded": "example.com"} {
		svc := scanapp.NewService(postgres.NewScanRepository(db), postgres.NewScanWorkflowRepository(db), postgres.NewAssetGroupRepository(db), postgres.NewScanRunRepository(db),
			nil, nil, nil, nil, nil, nil, nil, log,
			scanapp.WithScopeExclusionFilter(excludeNamed{excluded}), scanapp.WithAttributionGate(openGate{}),
			scanapp.WithActScope(actscope.New(f.enforcer, postgres.NewAssetRepository(db), noScopeTargets{}, noScopeRoots{})))
		sh := handler.NewScanHandler(svc, nil, nil, validator.New(), log)
		sh.SetReaderNames(f.filter)
		zh := handler.NewScanZoneHandler(nil, svc, log)
		zh.SetReaderNames(f.filter)
		base := "/api/v1/names-test/" + strings.ReplaceAll(name, " ", "-")
		f.router.Group(base, func(r Router) {
			r.POST("/zones", zh.Preview)
			r.POST("/workflow", sh.PreviewWorkflow)
		}, buildTokenTenantMiddlewares(f.auth, nil)...)

		for path, body := range map[string]string{
			"/zones":    `{"asset_group_ids":["%"],"targets":["typed.example.org"]}`,
			"/workflow": `{"scan_workflow_id":"` + wf + `","asset_group_ids":["%"],"targets":["typed.example.org"]}`,
		} {
			t.Run(name+path, func(t *testing.T) {
				post := func(u shared.ID, admin bool, group string) string {
					code, out := f.do(u, admin, http.MethodPost, base+path, json.RawMessage(strings.Replace(body, "%", group, 1)))
					if code != http.StatusOK {
						t.Fatalf("= %d %.300s", code, out)
					}
					return out
				}
				got := post(f.memberA, false, both)
				if strings.Contains(got, other) {
					t.Errorf("names %s: %.900s", other, got)
				}
				if !strings.Contains(got, `"text_hidden":true`) || !strings.Contains(got, `"names_hidden":1`) {
					t.Errorf("does not say that one name is left out: %.900s", got)
				}
				for _, keep := range []string{mine, "typed.example.org"} {
					if !strings.Contains(got, keep) {
						t.Errorf("does not name %s any more: %.900s", keep, got)
					}
				}
				if got := post(f.memberA, false, only); strings.Contains(got, "_hidden") {
					t.Errorf("a group in the reader's scope is limited: %.900s", got)
				}
				f.names.Store(0)
				got = post(f.owner, true, both)
				if strings.Contains(got, "_hidden") || (name == "outside asset excluded" && !strings.Contains(got, other)) || f.names.Load() != 0 {
					t.Errorf("owner is limited, or costs %d queries: %.900s", f.names.Load(), got)
				}
			})
		}
	}
}

// A scan's approval shows its targets and how they changed: the same limit.
func TestScanApproval_FollowsTheReadersDataScope_DB(t *testing.T) {
	f := newRunNamesFixture(t)
	db, log := &postgres.DB{DB: f.db}, logger.NewNop()
	mine, other := dsMarkerAssetA, dsMarkerAssetB
	f.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}',
		'{"mode":"on","rules":[{"id":"6b1f5d1e-6a8e-4f53-9d5a-1f3e1b2c3d4e","name":"Intrusive scans","enabled":true,"conditions":{"min_intensity":"intrusive"},"requirement":{"approvals":1}}]}') WHERE id = $1`, f.tenant.String())
	id, _, _ := f.seedRun(f.owner, mine, other)
	sid, _ := shared.IDFromString(id)
	scans := &routeScans{scans: map[string]*scan.Scan{id: {ID: sid, TenantID: f.tenant, Name: "s", Targets: []string{mine, other}}}}

	ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log)
	pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), nil, nil, nil, nil, log)
	pol.SetSettings(ts)
	repo := postgres.NewScanApprovalRepository(db)
	g := scangov.NewService(pol, ts, log)
	g.SetRequests(repo)
	g.SetApprovers(repo, nil)
	g.SetScans(scans)
	ah := handler.NewScanApprovalHandler(g, log)
	ah.SetReaderNames(f.filter)
	registerScanApprovalRoutes(f.router, ah, f.auth, nil)
	f.router.Group("/api/v1/names-test/approval", func(r Router) { r.GET("/{id}", ah.ScanStatus) }, buildTokenTenantMiddlewares(f.auth, nil)...)
	if _, err := g.Submit(t.Context(), f.tenant, sid, scangov.SubmitInput{Justification: "quarterly"}, scangov.Actor{UserID: f.owner.String()}); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE scan_approval_requests SET changes = jsonb_build_array(jsonb_build_object('field', 'targets', 'before', jsonb_build_array($2::text), 'after', jsonb_build_array($3::text, $2::text))) WHERE tenant_id = $1`,
		f.tenant.String(), other, mine)

	for name, path := range map[string]string{"list": "/api/v1/scan-approvals", "status": "/api/v1/names-test/approval/" + id} {
		body := f.get(f.memberA, false, path)
		if strings.Contains(body, other) || !strings.Contains(body, mine) || !strings.Contains(body, `"names_hidden":1,"targets_total":2`) {
			t.Errorf("%s for a limited reader: %.1200s", name, body)
		}
		f.names.Store(0)
		if body := f.get(f.owner, true, path); !strings.Contains(body, other) || strings.Contains(body, "names_hidden") || f.names.Load() != 0 {
			t.Errorf("%s for the owner (%d queries): %.900s", name, f.names.Load(), body)
		}
	}
}
