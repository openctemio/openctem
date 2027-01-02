package routes

// Layer 2 data scope (access groups → user_accessible_assets) over the real
// route registration, handlers, services and a migrated database.
//
// Each test reproduces one bypass from the 2026-10 data-scope audit (finding
// F4): a member whose scope is group A (asset A1) could read and change
// group B's asset B1 and finding FB through by-id routes, sub-resources,
// bulk-by-id actions and indirect lists. The same requests are also made as
// an administrator, as a member holding a full-data role (both see the whole
// tenant) and as members with no scope row, who see nothing: there is no
// "see everything" mode for them, whatever the organization's legacy
// members_without_group_see value says (owner decision D2, research doc 15
// L-04). Migration 000910 made 'everything' impossible to store; that the
// value is not read is pinned by the SQL builder tests.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	certificateapp "github.com/openctemio/openctem/server/internal/app/certificate"
	postureapp "github.com/openctemio/openctem/server/internal/app/posture"
	technologyapp "github.com/openctemio/openctem/server/internal/app/technology"
	webendpointapp "github.com/openctemio/openctem/server/internal/app/webendpoint"

	_ "github.com/lib/pq"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	"github.com/openctemio/openctem/server/internal/app/asset"
	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	"github.com/openctemio/openctem/server/internal/app/attack"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	explorationapp "github.com/openctemio/openctem/server/internal/app/exploration"
	"github.com/openctemio/openctem/server/internal/app/exposure"
	"github.com/openctemio/openctem/server/internal/app/finding"
	inboxapp "github.com/openctemio/openctem/server/internal/app/inbox"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/app/module"
	appremediation "github.com/openctemio/openctem/server/internal/app/remediation"
	threatapp "github.com/openctemio/openctem/server/internal/app/threat"
	vulnmatchapp "github.com/openctemio/openctem/server/internal/app/vulnmatch"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// Markers that only appear in group B's rows, so a response body that
// contains one has leaked out-of-scope data.
const (
	dsMarkerAssetB   = "dsb-b1.example.com"
	dsMarkerFindingB = "dsB-SECRET finding on B1"
	dsMarkerExpB     = "dsB-SECRET exposure on B1"
	dsMarkerAssetA   = "dsa-a1.example.com"
	dsMarkerFindingA = "dsA finding on A1"
)

type dsHarness struct {
	t   *testing.T
	db  *sql.DB
	srv *httptest.Server
	// router and enforcer let a test walk the registered routes or mount a
	// handler without the route guard.
	router   Router
	enforcer *datascope.Enforcer

	// memberFree and memberStrict have no scope row; memberFull has none
	// either but holds a has_full_data_access role.
	tenant, owner, memberA, memberFree, memberStrict, memberFull shared.ID
	assetA, assetB, findingA, findingB                           shared.ID
	exposureA, exposureB, group                                  shared.ID
}

// dsMemberPerms is what a generous custom "member" role holds: every
// permission the probed routes need, so a 404 can only come from data scope.
var dsMemberPerms = []string{ //nolint:gochecknoglobals // test fixture
	permission.AssetsRead.String(), permission.AssetsWrite.String(), permission.AssetsDelete.String(),
	permission.AttackPathsRead.String(),
	permission.FindingsRead.String(), permission.FindingsWrite.String(), permission.FindingsDelete.String(),
	permission.FindingsStatus.String(), permission.FindingsTriage.String(), permission.FindingsAssign.String(),
	permission.FindingsBulkUpdate.String(), permission.FindingsVerify.String(),
	permission.FindingsComment.String(), permission.FindingsSeverity.String(),
	permission.AssetGroupsRead.String(), permission.DashboardRead.String(),
	permission.ExposuresRead.String(), permission.ExposuresWrite.String(), permission.ExposuresTriage.String(),
	permission.ExposuresDelete.String(),
	permission.VulnerabilitiesRead.String(), permission.ScansRead.String(), permission.CTEMCyclesRead.String(),
	permission.AITriageRead.String(),
}

// dsAuth is a stand-in for UnifiedAuth: the test names the caller in headers.
func (h *dsHarness) dsAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		// The caller travels as a credential too (Authorization: Test <user>
		// [admin]), so an internal dispatch that forwards only credentials
		// (the dashboard overview) authenticates as the same caller.
		user, admin := r.Header.Get("X-Test-User"), r.Header.Get("X-Test-Admin") == "1"
		if f := strings.Fields(r.Header.Get("Authorization")); user == "" && len(f) >= 2 && f[0] == "Test" {
			user, admin = f[1], len(f) > 2 && f[2] == "admin"
		}
		// No user (an organization API key) leaves the user id unset, as the
		// API key authenticator does.
		if user != "" && user != (shared.ID{}).String() {
			ctx = context.WithValue(ctx, middleware.UserIDKey, user)
		}
		// A test that plays a caller of another organization names its tenant,
		// as the real principal carries it.
		tenant := h.tenant.String()
		if t := r.Header.Get("X-Test-Tenant"); t != "" {
			tenant = t
		}
		ctx = context.WithValue(ctx, middleware.TenantIDKey, tenant)
		ctx = context.WithValue(ctx, middleware.IsAdminKey, admin)
		perms := dsMemberPerms
		if p := r.Header.Get("X-Test-Perms"); p != "" {
			perms = strings.Split(p, ",")
		}
		ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func passthrough(next http.Handler) http.Handler { return next }

// dsOpenDB opens the harness database; the read query budget test swaps in a
// statement-counting driver (sqlcount).
var dsOpenDB = func(dsn string) (*sql.DB, error) { return sql.Open("postgres", dsn) } //nolint:gochecknoglobals // test seam

func newDSHarness(t *testing.T) *dsHarness {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set to a test database; skipping data-scope DB test")
	}
	sqldb, err := dsOpenDB(dbURL)
	if err != nil {
		t.Skipf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	if err := sqldb.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	h := &dsHarness{t: t, db: sqldb}
	h.seed()

	db := &postgres.DB{DB: sqldb}
	log := logger.NewNop()
	v := validator.New()
	tenantRepo := postgres.NewTenantRepository(db)

	enforcer := datascope.New(postgres.NewDataScopeRepository(db),
		func(ctx context.Context) datascope.Caller {
			// Like production, a request that names no user is an API key:
			// the stand-in authenticator never produces an internal call.
			uid := middleware.GetUserID(ctx)
			return datascope.Caller{UserID: uid, IsAdmin: middleware.IsAdmin(ctx), APIKey: uid == ""}
		}, log)
	enforcer.SetAdminLookup(func(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
		m, err := tenantRepo.GetMembership(ctx, userID, tenantID)
		if err != nil {
			return false, err
		}
		return m.IsOwner() || m.IsAdmin(), nil
	})

	enforcer.SetAggregateCheck(func(ctx context.Context) bool {
		return middleware.HasPermission(ctx, permission.DashboardsOrgView.String())
	})

	assetRepo := postgres.NewAssetRepository(db)
	findingRepo := postgres.NewFindingRepository(db)
	accessRepo := postgres.NewAccessControlRepository(db)

	assetSvc := asset.NewAssetService(assetRepo, log)
	assetSvc.SetAccessControlRepository(accessRepo)
	assetSvc.SetDataScope(enforcer)
	assetSvc.SetHiddenKeeper(postgres.NewScopeEffectsRepository(db))
	assetSvc.SetRepositoryExtensionRepository(postgres.NewRepositoryExtensionRepository(db))
	assetSvc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(db))
	assetSvc.SetAttributeSources(postgres.NewAssetAttributeSourceRepository(db), tenantRepo)
	assetSvc.SetChangeTimeline(postgres.NewAssetChangeEventRepository(db))
	assetSvc.SetTechnologyFacets(postgres.NewAssetTechnologyRepository(db))
	assetSvc.SetResolvedPorts(postgres.NewAssetRelationshipRepository(db))
	assetSvc.SetLineage(postgres.NewAssetRelationshipRepository(db))

	vulnSvc := finding.NewVulnerabilityService(postgres.NewVulnerabilityRepository(db), findingRepo, log)
	vulnSvc.SetCommentRepository(postgres.NewFindingCommentRepository(db))
	vulnSvc.SetAccessControlRepository(accessRepo)
	vulnSvc.SetAssigneeChecker(accessRepo)
	vulnSvc.SetDataScope(enforcer)
	vulnSvc.SetIssueLinkStore(postgres.NewFindingIssueLinkRepository(db))
	vulnSvc.SetAssetRepository(assetRepo)
	vulnSvc.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))

	groupSvc := asset.NewAssetGroupService(postgres.NewAssetGroupRepository(db), log)
	groupSvc.SetNeverScanned(postgres.NewAssetLastScanRepository(db))
	groupSvc.SetDataScope(enforcer)

	surfaceSvc := attack.NewSurfaceService(assetRepo, postgres.NewAssetRelationshipRepository(db), log)
	surfaceSvc.SetFindingRiskCounter(findingRepo)
	surfaceSvc.SetPathFindingReader(findingRepo)
	surfaceSvc.SetDataScope(enforcer)

	expSvc := exposure.NewExposureService(postgres.NewExposureRepository(db), postgres.NewExposureStateHistoryRepository(db), log)
	expSvc.SetDataScope(enforcer)
	expSvc.SetSeverityStore(postgres.NewExposureRepository(db))
	expSvc.SetItemReader(postgres.NewExposureRepository(db))

	dashSvc := module.NewDashboardService(postgres.NewDashboardRepository(sqldb), log)
	dashSvc.SetDataScope(enforcer)

	notifSvc := integration.NewNotificationService(postgres.NewNotificationRepository(db), nil, log)
	notifSvc.SetDataScope(enforcer)

	// The guard is installed on the token-tenant chain exactly as Register does.
	prevGuard := dataScopeGuardMiddleware
	dataScopeGuardMiddleware = middleware.DataScopeGuard(enforcer)
	t.Cleanup(func() { dataScopeGuardMiddleware = prevGuard })

	router := infrahttp.NewChiRouter()
	auth := Middleware(h.dsAuth)
	assetHandler := handler.NewAssetHandler(assetSvc, v, log)
	assetHandler.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
	assetHandler.SetSelections(selectionapp.NewService(assetRepo, enforcer))
	assetHandler.SetLastScans(postgres.NewAssetLastScanRepository(db))
	registerAssetRoutes(router, assetHandler, auth, nil)
	importHandler := handler.NewAssetImportHandler(asset.NewAssetImportService(assetRepo, log), log)
	importHandler.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
	registerAssetImportRoutes(router, importHandler, auth, nil)
	vulnHandler := handler.NewVulnerabilityHandler(vulnSvc, v, log)
	vulnHandler.SetFindingCorrelations(postgres.NewFindingCorrelationRepository(db))
	registerVulnerabilityRoutes(router, vulnHandler, nil, nil, nil, auth, nil)
	checks := postgres.NewAIChecks(db)
	registerAICheckRoutes(router, handler.NewAICheckHandler(aicheckapp.NewChecks(checks, checks, enforcer, func() {}),
		aicheckapp.NewResults(checks, checks, sameAsBefore{}, &takesAll{}), enforcer, log), auth, nil, passthrough)
	registerStoryRoutes(router, handler.NewStoryHandler(explorationapp.NewStoryService(vulnSvc, assetSvc,
		postgres.NewIngestReceiptRepository(db), postgres.NewStoryRepository(db), nil), log), auth, nil)
	registerAssetGroupRoutes(router, handler.NewAssetGroupHandler(groupSvc, v, log), auth, nil)
	registerAttackSurfaceRoutes(router, handler.NewAttackSurfaceHandler(surfaceSvc, log), auth, nil, passthrough)
	exposureHandler := handler.NewExposureHandler(expSvc, nil, v, log)
	registerExposureRoutes(router, exposureHandler, auth, nil, passthrough)
	registerExposureItemRoutes(router, exposureHandler, auth, nil, passthrough)
	registerDashboardRoutes(router, handler.NewDashboardHandler(dashSvc, log), auth, nil, log)
	// The dashboard's threat intel, validation, scan coverage and CTEM cycle
	// figures.
	tiHandler := handler.NewThreatIntelHandler(threatapp.NewIntelService(postgres.NewThreatIntelRepository(db), log), v, log)
	tiHandler.SetDataScope(enforcer)
	registerThreatIntelRoutes(router, tiHandler, auth, nil, nil)
	valHandler := handler.NewValidationHandler(nil, log)
	valHandler.SetCoverageReader(postgres.NewValidationEvidenceRepository(db))
	valHandler.SetDataScope(enforcer)
	registerValidationRoutes(router, valHandler, nil, nil, auth, nil)
	scanHandler := handler.NewScanHandler(nil, nil, postgres.NewScanCoverageRepository(db), v, log)
	scanHandler.SetDataScope(enforcer)
	registerScanRoutes(router, scanHandler, auth, nil, nil)
	registerCTEMCycleRoutes(router, handler.NewCTEMCycleHandler(postgres.NewCTEMCycleRepository(&postgres.DB{DB: sqldb}), postgres.NewCTEMCycleMetricsRepository(db), log).WithDataScope(enforcer), auth, nil, passthrough)
	registerNotificationRoutes(router, handler.NewNotificationHandler(notifSvc, log), auth, nil)
	// The Inbox summary every page load reads (its own vulnerability service
	// with the approval store, so the routes above keep theirs).
	inboxVuln := finding.NewVulnerabilityService(postgres.NewVulnerabilityRepository(db), findingRepo, log)
	inboxVuln.SetDataScope(enforcer)
	inboxVuln.SetApprovalRepository(postgres.NewFindingApprovalRepository(db))
	inboxTasks := appremediation.NewTaskService(postgres.NewRemediationTaskRepository(db), log)
	inboxTasks.SetDataScope(enforcer)
	registerInboxRoutes(router, handler.NewInboxHandler(inboxapp.NewService(inboxVuln, inboxTasks, nil).WithChecklists(postgres.NewPentestCampaignChecklistRepository(db)), log), auth, nil)

	// Asset sub-resources outside /assets/<uuid>: services, state history,
	// relationships, relationship suggestions, dedup reviews.
	relRepo := postgres.NewAssetRelationshipRepository(db)
	svcHandler := handler.NewAssetServiceHandler(postgres.NewAssetServiceRepository(db), assetRepo, v, log).SetDataScope(enforcer)
	historyHandler := handler.NewAssetStateHistoryHandler(postgres.NewAssetStateHistoryRepository(db), assetRepo, v, log).SetDataScope(enforcer).
		SetViaLabels(postgres.NewViaLabelRepository(db))
	relSvc := asset.NewAssetRelationshipService(relRepo, assetRepo, log)
	relSvc.SetDataScope(enforcer)
	relSvc.SetGraphReader(relRepo)
	suggSvc := asset.NewRelationshipSuggestionService(postgres.NewRelationshipSuggestionRepository(db), assetRepo, relRepo, log)
	suggSvc.SetDataScope(enforcer)
	dedupHandler := handler.NewAdminDedupHandler(postgres.NewAssetDedupRepository(db), log).SetDataScope(enforcer)
	registerAssetServiceRoutes(router, svcHandler, auth, nil)
	registerCertificateRoutes(router, handler.NewCertificateHandler(certificateapp.NewService(postgres.NewCertificateReadRepository(db), enforcer), log), auth, nil, func(next http.Handler) http.Handler { return next })
	registerTechnologyRoutes(router, handler.NewTechnologyHandler(technologyapp.NewService(postgres.NewTechnologyReadRepository(db), enforcer), log), auth, nil, func(next http.Handler) http.Handler { return next })
	registerEASMPostureRoutes(router, handler.NewEASMPostureHandler(postureapp.NewService(postgres.NewEASMPostureRepository(db), enforcer, log), nil, log), auth, nil, passthrough)
	registerWebEndpointRoutes(router, handler.NewWebEndpointHandler(webendpointapp.NewService(postgres.NewWebEndpointRepository(db), enforcer), nil, log), auth, nil)
	registerAssetStateHistoryRoutes(router, historyHandler, auth, nil)
	registerAssetRelationshipRoutes(router, handler.NewAssetRelationshipHandler(relSvc, v, log), auth, nil, passthrough)
	registerRelationshipSuggestionRoutes(router, handler.NewRelationshipSuggestionHandler(suggSvc, log), auth, nil, passthrough)
	registerAssetDedupRoutes(router, dedupHandler, auth, nil)
	assetHandler.SetAttentionSources(suggSvc, dedupHandler, nil)
	// Owner confirmation answers, with the real scope check, audit and notices.
	ownerConfirm := asset.NewOwnerConfirmationService(postgres.NewOwnerConfirmationRepository(db), enforcer, log)
	ownerConfirm.SetAudit(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
	ownerConfirm.SetNotifications(postgres.NewMemberLifecycleRepository(db), notifSvc)
	assetHandler.SetOwnerConfirmation(ownerConfirm)
	// The asset's software list (RFC-066).
	vmSvc := vulnmatchapp.NewService(postgres.NewSoftwareMatchRepository(db),
		vulnmatchapp.TenantPolicy(postgres.NewTenantRepository(db)), postgres.NewFindingRepository(db), log)
	vmSvc.SetLinkReader(postgres.NewSoftwareRepository(db))
	registerAssetSoftwareRoutes(router, handler.NewAssetSoftwareHandler(vmSvc, assetRepo, log).SetDataScope(enforcer), auth, nil)
	registerAssetTechnologyRoutes(router, handler.NewAssetTechnologyHandler(postgres.NewAssetTechnologyRepository(db), assetRepo, log).SetDataScope(enforcer), auth, nil)
	// A sub-resource with no scope code of its own: the guard alone covers it.
	router.Group("/api/v1/assets/{id}/owners", func(r Router) {
		r.GET("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	}, buildTokenTenantMiddlewares(auth, nil)...)

	h.router, h.enforcer = router, enforcer
	h.srv = httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(h.srv.Close)
	return h
}

func (h *dsHarness) exec(q string, args ...any) {
	h.t.Helper()
	if _, err := h.db.ExecContext(context.Background(), q, args...); err != nil {
		h.t.Fatalf("seed %q: %v", q, err)
	}
}

func (h *dsHarness) seed() {
	h.tenant = shared.NewID()
	h.owner, h.memberA, h.memberFree, h.memberStrict, h.memberFull = shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	h.assetA, h.assetB = shared.NewID(), shared.NewID()
	h.findingA, h.findingB = shared.NewID(), shared.NewID()
	h.exposureA, h.exposureB, h.group = shared.NewID(), shared.NewID(), shared.NewID()
	t := h.tenant.String()

	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, t, "ds-"+t)
	h.t.Cleanup(func() {
		ctx := context.Background()
		_, _ = h.db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, t)
		for _, u := range []shared.ID{h.owner, h.memberA, h.memberFree, h.memberStrict, h.memberFull} {
			_, _ = h.db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, u.String())
		}
	})
	for u, role := range map[shared.ID]string{h.owner: "owner", h.memberA: "member", h.memberFree: "member", h.memberStrict: "member", h.memberFull: "member"} {
		h.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, $3)`, u.String(), u.String()+"@ds.test", role)
		h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, u.String(), t, role)
		// The team role comes from the system role held (v_user_effective_role).
		roleID := map[string]string{"owner": "00000000-0000-0000-0000-000000000001", "member": "00000000-0000-0000-0000-000000000003"}[role]
		h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, u.String(), t, roleID)
	}
	// memberFull: a "Global Reader" custom role with full data access.
	fullRole := shared.NewID()
	h.exec(`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level, has_full_data_access) VALUES ($1, $2, $3, 'Global Reader', 30, TRUE)`,
		fullRole.String(), t, "ds-global-reader-"+fullRole.String()[:8])
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, h.memberFull.String(), t, fullRole.String())
	for id, name := range map[shared.ID]string{h.assetA: dsMarkerAssetA, h.assetB: dsMarkerAssetB} {
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`,
			id.String(), t, name)
	}
	for id, f := range map[shared.ID][2]string{h.findingA: {h.assetA.String(), dsMarkerFindingA}, h.findingB: {h.assetB.String(), dsMarkerFindingB}} {
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			VALUES ($1::uuid, $2, $3, 'sast', 'ds-tool', $4, 'high', $1::text, 'confirmed')`, id.String(), t, f[0], f[1])
	}
	for id, e := range map[shared.ID][2]string{h.exposureA: {h.assetA.String(), "dsA exposure on A1"}, h.exposureB: {h.assetB.String(), dsMarkerExpB}} {
		h.exec(`INSERT INTO exposure_events (id, tenant_id, asset_id, event_type, title, fingerprint, source, severity, state)
			VALUES ($1::uuid, $2, $3, 'port_open', $4, $1::text, 'ds', 'high', 'active')`, id.String(), t, e[0], e[1])
	}
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'ds-group')`, h.group.String(), t)
	h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2), ($1, $3)`,
		h.group.String(), h.assetA.String(), h.assetB.String())
	h.exec(`INSERT INTO finding_comments (finding_id, author_id, content, tenant_id) VALUES ($1, $2, $3, $4)`,
		h.findingB.String(), h.owner.String(), "dsB-SECRET comment", t)
	// The new-finding notices the platform broadcasts to the whole tenant.
	for id, msg := range map[shared.ID]string{h.findingA: dsMarkerFindingA, h.findingB: dsMarkerFindingB} {
		h.exec(`INSERT INTO notifications (tenant_id, audience, notification_type, title, body, severity, resource_type, resource_id)
			VALUES ($1, 'all', 'finding_new', 'New high finding', $2, 'high', 'finding', $3)`, t, msg, id.String())
	}
	// memberA's scope is asset A1 (what group membership materializes).
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		h.memberA.String(), t, h.assetA.String())
}

// do sends a request as user (admin when isAdmin) and returns status + body.
func (h *dsHarness) do(user shared.ID, isAdmin bool, method, path string, body any) (int, string) {
	h.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, h.srv.URL+path, rdr)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", user.String())
	auth := "Test " + user.String()
	if isAdmin {
		req.Header.Set("X-Test-Admin", "1")
		auth += " admin"
	}
	req.Header.Set("Authorization", auth)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (h *dsHarness) findingState(id shared.ID) (status, severity, assignee string) {
	h.t.Helper()
	var a sql.NullString
	if err := h.db.QueryRow(`SELECT status, severity, assigned_to::text FROM findings WHERE id = $1`, id.String()).
		Scan(&status, &severity, &a); err != nil {
		h.t.Fatal(err)
	}
	return status, severity, a.String
}

// --- By-id reads and sub-resources -----------------------------------------

func TestDataScope_ByIDReads_OutOfScopeIs404(t *testing.T) {
	h := newDSHarness(t)
	b, fb := h.assetB.String(), h.findingB.String()
	paths := []string{
		"/api/v1/assets/" + b,
		"/api/v1/assets/" + b + "/full",             // was BYPASS (full B1 body)
		"/api/v1/assets/" + b + "/findings",         // was BYPASS (listed FB)
		"/api/v1/assets/" + b + "/owners",           // sub-resource without scope code
		"/api/v1/assets/" + b + "/software",         // RFC-066
		"/api/v1/assets/" + b + "/technologies",     // RFC-112
		"/api/v1/findings/" + fb,                    // already honored
		"/api/v1/findings/" + fb + "/comments",      // was BYPASS (owner's comment)
		"/api/v1/findings/" + fb + "/dataflows",     // was BYPASS
		"/api/v1/exposures/" + h.exposureB.String(), // was BYPASS
	}
	for _, p := range paths {
		status, body := h.do(h.memberA, false, http.MethodGet, p, nil)
		if status != http.StatusNotFound {
			t.Errorf("memberA GET %s = %d, want 404 (body %.200s)", p, status, body)
		}
		if strings.Contains(body, dsMarkerAssetB) || strings.Contains(body, dsMarkerFindingB) || strings.Contains(body, "dsB-SECRET") {
			t.Errorf("memberA GET %s leaked group-B data: %.200s", p, body)
		}
	}
	// In-scope rows stay readable for the scoped member.
	for _, p := range []string{
		"/api/v1/assets/" + h.assetA.String(),
		"/api/v1/assets/" + h.assetA.String() + "/full",
		"/api/v1/assets/" + h.assetA.String() + "/findings",
		"/api/v1/assets/" + h.assetA.String() + "/owners",
		"/api/v1/assets/" + h.assetA.String() + "/software",
		"/api/v1/assets/" + h.assetA.String() + "/technologies",
		"/api/v1/findings/" + h.findingA.String(),
		"/api/v1/findings/" + h.findingA.String() + "/comments",
		"/api/v1/exposures/" + h.exposureA.String(),
	} {
		if status, body := h.do(h.memberA, false, http.MethodGet, p, nil); status != http.StatusOK {
			t.Errorf("memberA GET in-scope %s = %d, want 200 (body %.200s)", p, status, body)
		}
	}
}

func TestDataScope_ByIDReads_AdminAndUnrestrictedUnchanged(t *testing.T) {
	h := newDSHarness(t)
	b, fb := h.assetB.String(), h.findingB.String()
	for _, who := range []struct {
		name  string
		user  shared.ID
		admin bool
	}{{"owner", h.owner, true}, {"full-data role", h.memberFull, false}} {
		for _, p := range []string{
			"/api/v1/assets/" + b,
			"/api/v1/assets/" + b + "/full",
			"/api/v1/assets/" + b + "/findings",
			"/api/v1/assets/" + b + "/owners",
			"/api/v1/assets/" + b + "/software",
			"/api/v1/assets/" + b + "/technologies",
			"/api/v1/findings/" + fb,
			"/api/v1/findings/" + fb + "/comments",
			"/api/v1/exposures/" + h.exposureB.String(),
		} {
			if status, body := h.do(who.user, who.admin, http.MethodGet, p, nil); status != http.StatusOK {
				t.Errorf("%s GET %s = %d, want 200 (body %.200s)", who.name, p, status, body)
			}
		}
	}
}

// --- By-id writes ----------------------------------------------------------

func TestDataScope_ByIDWrites_OutOfScopeIs404AndUnchanged(t *testing.T) {
	h := newDSHarness(t)
	fb := "/api/v1/findings/" + h.findingB.String()
	writes := []struct {
		method, path string
		body         any
	}{
		{http.MethodPatch, fb + "/status", map[string]any{"status": "in_progress"}},
		{http.MethodPatch, fb + "/severity", map[string]any{"severity": "low", "reason": "probe"}},
		{http.MethodPatch, fb + "/triage", map[string]any{"reason": "x"}},
		{http.MethodPut, fb + "/tags", map[string]any{"tags": []string{"pwned"}}},
		{http.MethodPost, fb + "/assign", map[string]any{"user_id": h.memberA.String()}},
		{http.MethodPost, fb + "/comments", map[string]any{"content": "hi"}},
		{http.MethodDelete, fb, nil},
		{http.MethodPut, "/api/v1/assets/" + h.assetB.String(), map[string]any{"description": "pwned"}},
		{http.MethodPut, "/api/v1/assets/" + h.assetB.String() + "/repository", map[string]any{"default_branch": "pwned"}},
		{http.MethodPost, "/api/v1/assets/" + h.assetB.String() + "/archive", nil},
		{http.MethodDelete, "/api/v1/assets/" + h.assetB.String(), nil},
		{http.MethodPost, "/api/v1/exposures/" + h.exposureB.String() + "/resolve", map[string]any{"reason": "x"}},
		{http.MethodPost, "/api/v1/exposures/" + h.exposureB.String() + "/start-progress", map[string]any{"reason": "x"}},
		{http.MethodPatch, "/api/v1/exposures/" + h.exposureB.String() + "/severity", map[string]any{"severity": "low", "reason": "probe"}},
	}
	for _, w := range writes {
		status, body := h.do(h.memberA, false, w.method, w.path, w.body)
		if status != http.StatusNotFound {
			t.Errorf("memberA %s %s = %d, want 404 (body %.200s)", w.method, w.path, status, body)
		}
		if strings.Contains(body, dsMarkerFindingB) || strings.Contains(body, dsMarkerAssetB) {
			t.Errorf("memberA %s %s returned group-B data: %.200s", w.method, w.path, body)
		}
	}
	if st, sev, as := h.findingState(h.findingB); st != "confirmed" || sev != "high" || as != "" {
		t.Errorf("FB changed by an out-of-scope member: status=%s severity=%s assignee=%q", st, sev, as)
	}
	var desc sql.NullString
	var status string
	_ = h.db.QueryRow(`SELECT description, status FROM assets WHERE id = $1`, h.assetB.String()).Scan(&desc, &status)
	if desc.String == "pwned" || status != "active" {
		t.Errorf("B1 changed by an out-of-scope member: description=%q status=%s", desc.String, status)
	}
	var expState, expSeverity string
	_ = h.db.QueryRow(`SELECT state, severity FROM exposure_events WHERE id = $1`, h.exposureB.String()).Scan(&expState, &expSeverity)
	if expState != "active" || expSeverity != "high" {
		t.Errorf("exposure B changed by an out-of-scope member: state=%s severity=%s", expState, expSeverity)
	}

	// The same member can still change their own group's finding (an
	// upgrade: a downgrade may wait for approval).
	if status, body := h.do(h.memberA, false, http.MethodPatch, "/api/v1/findings/"+h.findingA.String()+"/severity",
		map[string]any{"severity": "critical", "reason": "in-scope change"}); status != http.StatusOK {
		t.Errorf("memberA PATCH in-scope severity = %d, want 200 (body %.200s)", status, body)
	}
	// And an admin can change group B's.
	if status, body := h.do(h.owner, true, http.MethodPatch, fb+"/severity", map[string]any{"severity": "critical", "reason": "admin change"}); status != http.StatusOK {
		t.Errorf("owner PATCH FB severity = %d, want 200 (body %.200s)", status, body)
	}
}

func TestDataScope_BulkByID_SkipsOutOfScope(t *testing.T) {
	h := newDSHarness(t)
	ids := []string{h.findingA.String(), h.findingB.String()}

	status, body := h.do(h.memberA, false, http.MethodPost, "/api/v1/findings/bulk/status",
		map[string]any{"finding_ids": ids, "status": "in_progress"})
	if status != http.StatusOK {
		t.Fatalf("bulk status = %d (body %.300s)", status, body)
	}
	if st, _, _ := h.findingState(h.findingB); st != "confirmed" {
		t.Errorf("bulk status changed out-of-scope FB to %s", st)
	}
	if st, _, _ := h.findingState(h.findingA); st != "in_progress" {
		t.Errorf("bulk status did not change in-scope FA (status %s)", st)
	}
	if !strings.Contains(body, h.findingB.String()+": not found") {
		t.Errorf("bulk status should report FB exactly like a missing id; body %.300s", body)
	}

	status, body = h.do(h.memberA, false, http.MethodPost, "/api/v1/findings/bulk/assign",
		map[string]any{"finding_ids": ids, "user_id": h.memberA.String()})
	if status != http.StatusOK {
		t.Fatalf("bulk assign = %d (body %.300s)", status, body)
	}
	if _, _, as := h.findingState(h.findingB); as != "" {
		t.Errorf("bulk assign assigned out-of-scope FB to %s", as)
	}
	if _, _, as := h.findingState(h.findingA); as != h.memberA.String() {
		t.Errorf("bulk assign did not assign in-scope FA (assignee %q)", as)
	}

	// Asset bulk status: B1 is skipped, A1 is archived.
	status, body = h.do(h.memberA, false, http.MethodPost, "/api/v1/assets/bulk/status",
		map[string]any{"asset_ids": []string{h.assetA.String(), h.assetB.String()}, "status": "inactive"})
	if status != http.StatusOK {
		t.Fatalf("asset bulk status = %d (body %.300s)", status, body)
	}
	var sa, sb string
	_ = h.db.QueryRow(`SELECT status FROM assets WHERE id = $1`, h.assetA.String()).Scan(&sa)
	_ = h.db.QueryRow(`SELECT status FROM assets WHERE id = $1`, h.assetB.String()).Scan(&sb)
	if sa != "inactive" || sb != "active" {
		t.Errorf("asset bulk status: A1=%s (want inactive) B1=%s (want active)", sa, sb)
	}

	// The owner's bulk call still reaches group B.
	status, body = h.do(h.owner, true, http.MethodPost, "/api/v1/findings/bulk/status",
		map[string]any{"finding_ids": []string{h.findingB.String()}, "status": "in_progress"})
	if status != http.StatusOK {
		t.Fatalf("owner bulk status = %d (body %.300s)", status, body)
	}
	if st, _, _ := h.findingState(h.findingB); st != "in_progress" {
		t.Errorf("owner bulk status did not change FB (status %s)", st)
	}
}

// --- Indirect lists --------------------------------------------------------

func TestDataScope_IndirectLists_FilterForScopedMemberOnly(t *testing.T) {
	h := newDSHarness(t)
	g := h.group.String()
	lists := []struct {
		path   string
		marker string // group-B marker the list must not show to memberA
		keep   string // group-A marker it must still show
	}{
		{"/api/v1/asset-groups/" + g + "/assets", dsMarkerAssetB, dsMarkerAssetA},
		{"/api/v1/asset-groups/" + g + "/findings", dsMarkerFindingB, dsMarkerFindingA},
		{"/api/v1/exposures", dsMarkerExpB, "dsA exposure on A1"},
		{"/api/v1/dashboard/stats", dsMarkerFindingB, dsMarkerFindingA},
		{"/api/v1/attack-surface/attack-paths", h.assetB.String(), h.assetA.String()},
		{"/api/v1/attack-surface/stats", dsMarkerAssetB, dsMarkerAssetA},
		{"/api/v1/notifications", dsMarkerFindingB, dsMarkerFindingA},
	}
	for _, l := range lists {
		status, body := h.do(h.memberA, false, http.MethodGet, l.path, nil)
		if status != http.StatusOK {
			t.Errorf("memberA GET %s = %d (body %.200s)", l.path, status, body)
			continue
		}
		if strings.Contains(body, l.marker) {
			t.Errorf("memberA GET %s leaked group-B row %q", l.path, l.marker)
		}
		if !strings.Contains(body, l.keep) {
			t.Errorf("memberA GET %s lost in-scope row %q (body %.300s)", l.path, l.keep, body)
		}
		// Admins and full-data roles keep the full, tenant-wide view.
		for _, who := range []struct {
			name  string
			user  shared.ID
			admin bool
		}{{"owner", h.owner, true}, {"full-data role", h.memberFull, false}} {
			status, body := h.do(who.user, who.admin, http.MethodGet, l.path, nil)
			if status != http.StatusOK || !strings.Contains(body, l.marker) || !strings.Contains(body, l.keep) {
				t.Errorf("%s GET %s = %d, want both rows (body %.300s)", who.name, l.path, status, body)
			}
		}
	}

	// Unread badge counts the same rows the inbox shows.
	_, a := h.do(h.memberA, false, http.MethodGet, "/api/v1/notifications/unread-count", nil)
	_, o := h.do(h.owner, true, http.MethodGet, "/api/v1/notifications/unread-count", nil)
	if !strings.Contains(a, `"count":1`) || !strings.Contains(o, `"count":2`) {
		t.Errorf("unread counts: memberA %s (want 1), owner %s (want 2)", a, o)
	}
}

// --- Attack paths to one asset ------------------------------------------------

// The attack paths to an asset answer 404 for an asset outside the caller's
// data scope or outside the tenant, and 200 with the asset for one in scope.
func TestDataScope_AttackPathsToAsset(t *testing.T) {
	h := newDSHarness(t)
	path := func(id string) string { return "/api/v1/attack-surface/attack-paths/" + id }

	status, body := h.do(h.memberA, false, http.MethodGet, path(h.assetB.String()), nil)
	if status != http.StatusNotFound || strings.Contains(body, dsMarkerAssetB) {
		t.Errorf("memberA GET out-of-scope target = %d, want 404 without its data (body %.200s)", status, body)
	}
	status, body = h.do(h.memberA, false, http.MethodGet, path(h.assetA.String()), nil)
	if status != http.StatusOK || !strings.Contains(body, dsMarkerAssetA) || strings.Contains(body, dsMarkerAssetB) {
		t.Errorf("memberA GET in-scope target = %d (body %.300s)", status, body)
	}
	status, body = h.do(h.owner, true, http.MethodGet, path(h.assetB.String()), nil)
	if status != http.StatusOK || !strings.Contains(body, dsMarkerAssetB) {
		t.Errorf("owner GET target = %d (body %.300s)", status, body)
	}
	// A member with no scope row sees nothing.
	if status, _ := h.do(h.memberStrict, false, http.MethodGet, path(h.assetA.String()), nil); status != http.StatusNotFound {
		t.Errorf("scopeless member GET target = %d, want 404", status)
	}

	// Another tenant's asset is 404, even for this tenant's owner.
	other, foreign := shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other.String(), "ds-other-"+other.String())
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'ds-foreign-asset', 'domain', 'public', 'high')`,
		foreign.String(), other.String())
	status, body = h.do(h.owner, true, http.MethodGet, path(foreign.String()), nil)
	if status != http.StatusNotFound || strings.Contains(body, "ds-foreign-asset") {
		t.Errorf("owner GET another tenant's asset = %d, want 404 (body %.200s)", status, body)
	}
}

// --- Members without a scope row see nothing ---------------------------------

// A member with no scope row sees nothing on every list, by-id read (404,
// never 403), count, search and export, while the owner and a full-data role
// see the whole tenant.
func TestDataScope_ScopelessMember_SeesNothingEverywhere(t *testing.T) {
	h := newDSHarness(t)
	a, b := h.assetA.String(), h.assetB.String()
	fa, fb := h.findingA.String(), h.findingB.String()
	byID := []string{
		"/api/v1/assets/" + a, "/api/v1/assets/" + b,
		"/api/v1/assets/" + b + "/full",
		"/api/v1/assets/" + b + "/findings",
		"/api/v1/assets/" + b + "/owners",
		"/api/v1/findings/" + fa, "/api/v1/findings/" + fb,
		"/api/v1/findings/" + fb + "/comments",
		"/api/v1/exposures/" + h.exposureA.String(), "/api/v1/exposures/" + h.exposureB.String(),
	}
	// Lists, searches, counts and exports: none may carry a row of A or B.
	reads := []string{
		"/api/v1/assets?per_page=100",
		"/api/v1/assets?search=example.com",
		"/api/v1/assets/stats",
		"/api/v1/findings?per_page=100",
		"/api/v1/findings?search=finding",
		"/api/v1/findings/stats",
		"/api/v1/exposures",
		"/api/v1/notifications",
		"/api/v1/asset-groups/" + h.group.String() + "/assets",
		"/api/v1/asset-groups/" + h.group.String() + "/findings",
		"/api/v1/dashboard/stats",
	}
	markers := []string{dsMarkerAssetA, dsMarkerAssetB, dsMarkerFindingA, dsMarkerFindingB, dsMarkerExpB, "dsA exposure on A1"}
	for _, u := range []shared.ID{h.memberFree, h.memberStrict} {
		for _, p := range byID {
			if status, body := h.do(u, false, http.MethodGet, p, nil); status != http.StatusNotFound {
				t.Errorf("scopeless member GET %s = %d, want 404 (body %.200s)", p, status, body)
			}
		}
		for _, p := range reads {
			status, body := h.do(u, false, http.MethodGet, p, nil)
			if status != http.StatusOK && status != http.StatusNotFound {
				t.Errorf("scopeless member GET %s = %d (body %.200s)", p, status, body)
				continue
			}
			for _, m := range markers {
				if strings.Contains(body, m) {
					t.Errorf("scopeless member GET %s leaked %q (body %.300s)", p, m, body)
				}
			}
		}
		// Stats count nothing.
		if _, body := h.do(u, false, http.MethodGet, "/api/v1/findings/stats", nil); !strings.Contains(body, `"total":0`) {
			t.Errorf("scopeless member finding stats not empty: %.300s", body)
		}
		if _, body := h.do(u, false, http.MethodGet, "/api/v1/assets/stats", nil); !strings.Contains(body, `"total":0`) {
			t.Errorf("scopeless member asset stats not empty: %.300s", body)
		}
	}
	// Owner and full-data role: unchanged, the whole tenant.
	for _, who := range []struct {
		name  string
		user  shared.ID
		admin bool
	}{{"owner", h.owner, true}, {"full-data role", h.memberFull, false}} {
		for _, p := range byID {
			if status, body := h.do(who.user, who.admin, http.MethodGet, p, nil); status != http.StatusOK {
				t.Errorf("%s GET %s = %d, want 200 (body %.200s)", who.name, p, status, body)
			}
		}
		for _, l := range []struct{ path, marker string }{
			{"/api/v1/assets?per_page=100", dsMarkerAssetB},
			{"/api/v1/findings?per_page=100", dsMarkerFindingB},
			{"/api/v1/exposures", dsMarkerExpB},
		} {
			if _, body := h.do(who.user, who.admin, http.MethodGet, l.path, nil); !strings.Contains(body, l.marker) {
				t.Errorf("%s GET %s lost %q", who.name, l.path, l.marker)
			}
		}
	}
}

// --- Real-time push and WebSocket channels -----------------------------------

func TestDataScope_PushRecipientsAndFindingChannels(t *testing.T) {
	h := newDSHarness(t)
	db := &postgres.DB{DB: h.db}
	repo := postgres.NewNotificationRepository(db)
	tenantRepo := postgres.NewTenantRepository(db)

	recipients := func(findingID shared.ID) map[shared.ID]bool {
		n := notification.NewNotification(notification.NotificationParams{
			TenantID: h.tenant, Audience: notification.AudienceAll, NotificationType: notification.TypeFindingNew,
			Severity: "high", Title: "t", ResourceType: "finding", ResourceID: &findingID,
		})
		ids, err := repo.ListRecipients(context.Background(), n)
		if err != nil {
			t.Fatal(err)
		}
		out := map[shared.ID]bool{}
		for _, id := range ids {
			out[id] = true
		}
		return out
	}
	rb := recipients(h.findingB)
	if rb[h.memberA] || rb[h.memberFree] || !rb[h.owner] || !rb[h.memberFull] {
		t.Errorf("push for FB: memberA=%v memberFree=%v (want false) owner=%v memberFull=%v (want true)",
			rb[h.memberA], rb[h.memberFree], rb[h.owner], rb[h.memberFull])
	}
	// A member with no scope row gets no finding push.
	if ra := recipients(h.findingA); !ra[h.memberA] || ra[h.memberFree] || ra[h.memberStrict] {
		t.Errorf("push for FA: memberA=%v (want true) memberFree=%v memberStrict=%v (want false)",
			ra[h.memberA], ra[h.memberFree], ra[h.memberStrict])
	}

	// WebSocket finding:{id}/triage:{id} subscriptions resolve the user's
	// scope from their membership (no request context).
	enforcer := datascope.New(postgres.NewDataScopeRepository(db), nil, logger.NewNop())
	enforcer.SetAdminLookup(func(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
		m, err := tenantRepo.GetMembership(ctx, userID, tenantID)
		if err != nil {
			return false, err
		}
		return m.IsOwner() || m.IsAdmin(), nil
	})
	ctx := context.Background()
	if enforcer.AssertFindingForUser(ctx, h.tenant, h.memberA, h.findingB) == nil {
		t.Error("memberA may subscribe to finding:FB")
	}
	if err := enforcer.AssertFindingForUser(ctx, h.tenant, h.memberA, h.findingA); err != nil {
		t.Errorf("memberA refused finding:FA: %v", err)
	}
	if err := enforcer.AssertFindingForUser(ctx, h.tenant, h.owner, h.findingB); err != nil {
		t.Errorf("owner refused finding:FB: %v", err)
	}
	if enforcer.AssertFindingForUser(ctx, h.tenant, h.memberFree, h.findingB) == nil {
		t.Error("a member without a scope row may subscribe to finding:FB")
	}
	if err := enforcer.AssertFindingForUser(ctx, h.tenant, h.memberFull, h.findingB); err != nil {
		t.Errorf("full-data role refused finding:FB: %v", err)
	}
}

// --- Repository paths not reached over HTTP above ----------------------------

func TestDataScope_AffectedAssets(t *testing.T) {
	h := newDSHarness(t)
	ctx := context.Background()
	db := &postgres.DB{DB: h.db}

	// One CVE affecting both assets.
	vulnID := shared.NewID()
	cve := "CVE-2099-" + vulnID.String()[28:]
	h.exec(`INSERT INTO vulnerabilities (id, cve_id, title) VALUES ($1, $2, 'ds cve')`, vulnID.String(), cve)
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM vulnerabilities WHERE id = $1`, vulnID.String())
	})
	h.exec(`UPDATE findings SET vulnerability_id = $1 WHERE id IN ($2, $3)`, vulnID.String(), h.findingA.String(), h.findingB.String())

	repo := postgres.NewFindingRepository(db)
	scope := &shared.DataScope{TenantID: h.tenant, UserID: h.memberA}
	res, err := repo.ListAffectedAssetsByVulnerabilityID(ctx, h.tenant, vulnID, true, pagination.New(1, 20), scope)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || len(res.Data) != 1 || res.Data[0].AssetID != h.assetA.String() {
		t.Errorf("scoped affected assets = total %d rows %+v, want only A1", res.Total, res.Data)
	}
	res, err = repo.ListAffectedAssetsByVulnerabilityID(ctx, h.tenant, vulnID, true, pagination.New(1, 20), nil)
	if err != nil || res.Total != 2 {
		t.Errorf("unscoped affected assets = %d (err %v), want 2", res.Total, err)
	}
}

// --- Asset sub-resources outside /assets/<uuid> -------------------------------
//
// Services, state history, relationships, relationship suggestions and dedup
// reviews hang off assets but live under their own prefixes, so the by-id
// guard on /api/v1/assets/<uuid> never saw them. A scoped member must see and
// change only the rows of assets in their scope; a row that links an in-scope
// asset to an out-of-scope one (a relationship, a suggestion, a dedup review)
// is out of scope, because returning it would reveal the other asset.

const (
	dsMarkerAssetA2 = "dsa-a2.example.com"
	dsMarkerSvcA    = "dsA-svc"
	dsMarkerSvcB    = "dsB-SECRET-svc"
	dsMarkerHistA   = "dsA-hist"
	dsMarkerHistB   = "dsB-SECRET-hist"
	dsMarkerSuggA   = "dsA-suggestion"
	dsMarkerSuggB   = "dsB-SECRET-suggestion"
	dsMarkerLogA    = "dsA-merged-name"
	dsMarkerLogB    = "dsB-SECRET-merged-name"
)

type dsSubresources struct {
	assetA2, svcA, svcB, histA, histB, relAA, relAB shared.ID
	suggAA, suggAB, reviewAA, reviewAB              shared.ID
}

// seedSubresources adds a second in-scope asset A2 and, for each kind of
// sub-resource, one row that stays inside memberA's scope and one that
// reaches group B's asset B1.
func (h *dsHarness) seedSubresources() dsSubresources {
	h.t.Helper()
	t := h.tenant.String()
	r := dsSubresources{
		assetA2: shared.NewID(), svcA: shared.NewID(), svcB: shared.NewID(),
		histA: shared.NewID(), histB: shared.NewID(), relAA: shared.NewID(), relAB: shared.NewID(),
		suggAA: shared.NewID(), suggAB: shared.NewID(), reviewAA: shared.NewID(), reviewAB: shared.NewID(),
	}
	a1, a2, b1 := h.assetA.String(), r.assetA2.String(), h.assetB.String()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`,
		a2, t, dsMarkerAssetA2)
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		h.memberA.String(), t, a2)
	h.exec(`INSERT INTO asset_services (id, tenant_id, asset_id, port, protocol, name, service_type, is_public, exposure)
		VALUES ($1, $3, $4, 443, 'tcp', $5, 'https', TRUE, 'public'), ($2, $3, $6, 8443, 'tcp', $7, 'https', TRUE, 'public')`,
		r.svcA.String(), r.svcB.String(), t, a1, dsMarkerSvcA, b1, dsMarkerSvcB)
	h.exec(`INSERT INTO asset_state_history (id, tenant_id, asset_id, change_type, new_value, reason, source, changed_at)
		VALUES ($1, $3, $4, 'appeared', $5, $5, 'scan', NOW()), ($2, $3, $6, 'appeared', $7, $7, 'scan', NOW())`,
		r.histA.String(), r.histB.String(), t, a1, dsMarkerHistA, b1, dsMarkerHistB)
	h.exec(`INSERT INTO asset_relationships (id, tenant_id, source_asset_id, target_asset_id, relationship_type)
		VALUES ($1, $3, $4, $5, 'depends_on'), ($2, $3, $4, $6, 'depends_on')`,
		r.relAA.String(), r.relAB.String(), t, a1, a2, b1)
	h.exec(`INSERT INTO relationship_suggestions (id, tenant_id, source_asset_id, target_asset_id, relationship_type, reason, status)
		VALUES ($1, $3, $4, $5, 'cname_of', $7, 'pending'), ($2, $3, $4, $6, 'cname_of', $8, 'pending')`,
		r.suggAA.String(), r.suggAB.String(), t, a1, a2, b1, dsMarkerSuggA, dsMarkerSuggB)
	h.exec(`INSERT INTO asset_dedup_review (id, tenant_id, normalized_name, asset_type, keep_asset_id, keep_asset_name, merge_asset_ids, merge_asset_names, status)
		VALUES ($1, $3, 'dsa', 'domain', $4, $5, ARRAY[$6]::uuid[], ARRAY[$7], 'pending'),
		       ($2, $3, 'dsb', 'domain', $8, $9, ARRAY[$4]::uuid[], ARRAY[$5], 'pending')`,
		r.reviewAA.String(), r.reviewAB.String(), t, a1, dsMarkerAssetA, a2, dsMarkerAssetA2, b1, dsMarkerAssetB)
	h.exec(`INSERT INTO asset_merge_log (tenant_id, kept_asset_id, kept_asset_name, merged_asset_name, correlation_type, action)
		VALUES ($1, $2, $3, $4, 'admin_review', 'merge'), ($1, $5, $6, $7, 'admin_review', 'merge')`,
		t, a1, dsMarkerAssetA, dsMarkerLogA, b1, dsMarkerAssetB, dsMarkerLogB)
	return r
}

func dsLeaksB(body string) bool {
	for _, m := range []string{dsMarkerAssetB, dsMarkerSvcB, dsMarkerHistB, dsMarkerSuggB, dsMarkerLogB, "dsB-SECRET"} {
		if strings.Contains(body, m) {
			return true
		}
	}
	return false
}

func TestDataScope_SubresourceLists_FilterForScopedMemberOnly(t *testing.T) {
	h := newDSHarness(t)
	r := h.seedSubresources()
	lists := []struct {
		path string
		keep string // in-scope row the scoped member must still see
		hide string // out-of-scope row the scoped member must not see
	}{
		{"/api/v1/state-history/appearances", dsMarkerHistA, dsMarkerHistB},
		{"/api/v1/assets/" + h.assetA.String() + "/relationships", r.relAA.String(), r.relAB.String()},
		{"/api/v1/assets/" + h.assetA.String() + "/relationships/groups", r.relAA.String(), r.relAB.String()},
		{"/api/v1/relationships/suggestions", dsMarkerSuggA, dsMarkerSuggB},
		{"/api/v1/assets/dedup/reviews", r.reviewAA.String(), r.reviewAB.String()},
		{"/api/v1/assets/dedup/merge-log", dsMarkerLogA, dsMarkerLogB},
	}
	for _, l := range lists {
		status, body := h.do(h.memberA, false, http.MethodGet, l.path, nil)
		if status != http.StatusOK {
			t.Errorf("memberA GET %s = %d (body %.200s)", l.path, status, body)
			continue
		}
		if strings.Contains(body, l.hide) || dsLeaksB(body) {
			t.Errorf("memberA GET %s leaked an out-of-scope row: %.400s", l.path, body)
		}
		if !strings.Contains(body, l.keep) {
			t.Errorf("memberA GET %s lost the in-scope row %q (body %.300s)", l.path, l.keep, body)
		}
		for _, who := range []struct {
			name  string
			user  shared.ID
			admin bool
		}{{"owner", h.owner, true}, {"full-data role", h.memberFull, false}} {
			status, body := h.do(who.user, who.admin, http.MethodGet, l.path, nil)
			if status != http.StatusOK || !strings.Contains(body, l.keep) || !strings.Contains(body, l.hide) {
				t.Errorf("%s GET %s = %d, want both rows (body %.300s)", who.name, l.path, status, body)
			}
		}
		// A member with no scope row sees neither row.
		if _, body := h.do(h.memberFree, false, http.MethodGet, l.path, nil); strings.Contains(body, l.keep) || strings.Contains(body, l.hide) {
			t.Errorf("scopeless member GET %s saw rows (body %.300s)", l.path, body)
		}
	}

	// Aggregates count only in-scope rows for the scoped member.
	counts := []struct {
		path, member, owner string
	}{
		{"/api/v1/state-history/counts", `"appeared":1`, `"appeared":2`},
		{"/api/v1/relationships/suggestions/count", `"count":1`, `"count":2`},
	}
	for _, c := range counts {
		_, m := h.do(h.memberA, false, http.MethodGet, c.path, nil)
		_, o := h.do(h.owner, true, http.MethodGet, c.path, nil)
		if !strings.Contains(m, c.member) || !strings.Contains(o, c.owner) {
			t.Errorf("GET %s: memberA %.300s (want %s); owner %.300s (want %s)", c.path, m, c.member, o, c.owner)
		}
	}
}

func TestDataScope_SubresourceByID_OutOfScopeIs404AndUnchanged(t *testing.T) {
	h := newDSHarness(t)
	r := h.seedSubresources()
	reqs := []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/api/v1/assets/" + h.assetB.String() + "/services", nil},
		{http.MethodPost, "/api/v1/assets/" + h.assetB.String() + "/services", map[string]any{"port": 8443, "protocol": "tcp", "name": "pwned"}},
		{http.MethodGet, "/api/v1/assets/" + h.assetB.String() + "/state-history", nil},
		{http.MethodGet, "/api/v1/relationships/" + r.relAB.String(), nil},
		{http.MethodPut, "/api/v1/relationships/" + r.relAB.String(), map[string]any{"description": "pwned"}},
		{http.MethodDelete, "/api/v1/relationships/" + r.relAB.String(), nil},
		{http.MethodPost, "/api/v1/relationships/suggestions/" + r.suggAB.String() + "/approve", nil},
		{http.MethodPost, "/api/v1/relationships/suggestions/" + r.suggAB.String() + "/dismiss", nil},
		{http.MethodPatch, "/api/v1/relationships/suggestions/" + r.suggAB.String() + "/type", map[string]any{"relationship_type": "depends_on"}},
		{http.MethodPost, "/api/v1/assets/dedup/reviews/" + r.reviewAB.String() + "/approve", nil},
		{http.MethodPost, "/api/v1/assets/dedup/reviews/" + r.reviewAB.String() + "/reject", nil},
	}
	for _, q := range reqs {
		status, body := h.do(h.memberA, false, q.method, q.path, q.body)
		if status != http.StatusNotFound {
			t.Errorf("memberA %s %s = %d, want 404 (body %.200s)", q.method, q.path, status, body)
		}
		if dsLeaksB(body) {
			t.Errorf("memberA %s %s returned group-B data: %.200s", q.method, q.path, body)
		}
	}
	var n int
	var name, desc, suggStatus, suggType, reviewStatus sql.NullString
	_ = h.db.QueryRow(`SELECT name FROM asset_services WHERE id = $1`, r.svcB.String()).Scan(&name)
	if name.String != dsMarkerSvcB {
		t.Errorf("service B changed or deleted by an out-of-scope member: name=%q", name.String)
	}
	_ = h.db.QueryRow(`SELECT description FROM asset_relationships WHERE id = $1`, r.relAB.String()).Scan(&desc)
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM asset_relationships WHERE id = $1`, r.relAB.String()).Scan(&n)
	if n != 1 || desc.String == "pwned" {
		t.Errorf("relationship A1->B1 changed by an out-of-scope member: exists=%d description=%q", n, desc.String)
	}
	_ = h.db.QueryRow(`SELECT status, relationship_type FROM relationship_suggestions WHERE id = $1`, r.suggAB.String()).Scan(&suggStatus, &suggType)
	if suggStatus.String != "pending" || suggType.String != "cname_of" {
		t.Errorf("suggestion A1->B1 changed by an out-of-scope member: %s %s", suggStatus.String, suggType.String)
	}
	_ = h.db.QueryRow(`SELECT status FROM asset_dedup_review WHERE id = $1`, r.reviewAB.String()).Scan(&reviewStatus)
	if reviewStatus.String != "pending" {
		t.Errorf("dedup review A1+B1 changed by an out-of-scope member: %s", reviewStatus.String)
	}
	_ = h.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE id = $1`, h.assetB.String()).Scan(&n)
	if n != 1 {
		t.Error("B1 was merged away by an out-of-scope member")
	}

	// In-scope rows stay usable.
	for _, q := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/assets/" + h.assetA.String() + "/services"},
		{http.MethodGet, "/api/v1/assets/" + h.assetA.String() + "/state-history"},
		{http.MethodGet, "/api/v1/relationships/" + r.relAA.String()},
		{http.MethodPost, "/api/v1/relationships/suggestions/" + r.suggAA.String() + "/dismiss"},
		{http.MethodPost, "/api/v1/assets/dedup/reviews/" + r.reviewAA.String() + "/reject"},
	} {
		if status, body := h.do(h.memberA, false, q.method, q.path, nil); status != http.StatusOK {
			t.Errorf("memberA %s in-scope %s = %d, want 200 (body %.200s)", q.method, q.path, status, body)
		}
	}
	// An administrator still reaches group B's rows.
	if status, body := h.do(h.owner, true, http.MethodGet, "/api/v1/relationships/"+r.relAB.String(), nil); status != http.StatusOK {
		t.Errorf("owner GET relationship A1->B1 = %d (body %.200s)", status, body)
	}
}

func TestDataScope_SubresourceWrites_TargetMustBeInScope(t *testing.T) {
	h := newDSHarness(t)
	r := h.seedSubresources()
	count := func() int {
		var n int
		_ = h.db.QueryRow(`SELECT COUNT(*) FROM asset_relationships WHERE source_asset_id = $1 AND target_asset_id = $2 AND relationship_type = 'cname_of'`,
			h.assetA.String(), h.assetB.String()).Scan(&n)
		return n
	}
	base := "/api/v1/assets/" + h.assetA.String() + "/relationships"
	status, body := h.do(h.memberA, false, http.MethodPost, base, map[string]any{"target_asset_id": h.assetB.String(), "type": "cname_of"})
	if status == http.StatusCreated || dsLeaksB(body) {
		t.Errorf("memberA linked A1 to out-of-scope B1: %d %.200s", status, body)
	}
	_, _ = h.do(h.memberA, false, http.MethodPost, base+"/batch", map[string]any{
		"items": []map[string]any{{"target_asset_id": h.assetB.String(), "type": "cname_of"}},
	})
	if count() != 0 {
		t.Error("an out-of-scope relationship target was linked")
	}
	// The registry's relationship check runs only after the scope check, so a
	// disallowed pair to an out-of-scope target answers like a missing
	// target and never names that target's type.
	stOut, bodyOut := h.do(h.memberA, false, http.MethodPost, base, map[string]any{"target_asset_id": h.assetB.String(), "type": "runs_on"})
	stMissing, _ := h.do(h.memberA, false, http.MethodPost, base, map[string]any{"target_asset_id": shared.NewID().String(), "type": "runs_on"})
	if stOut != stMissing || strings.Contains(bodyOut, "cannot") {
		t.Errorf("out-of-scope target with a disallowed type = %d %.200s, missing target = %d", stOut, bodyOut, stMissing)
	}
	// The same link to an in-scope target works.
	if status, body := h.do(h.memberA, false, http.MethodPost, base, map[string]any{"target_asset_id": r.assetA2.String(), "type": "cname_of"}); status != http.StatusCreated {
		t.Errorf("memberA link A1->A2 = %d (body %.200s)", status, body)
	}

	// Generating reads and replaces every pending suggestion of the
	// organization: a scoped member may not trigger it.
	if status, body := h.do(h.memberA, false, http.MethodPost, "/api/v1/relationships/suggestions/generate", nil); status != http.StatusForbidden {
		t.Errorf("memberA generate = %d, want 403 (body %.200s)", status, body)
	}

	// Approve-all only approves the suggestions the member can see.
	if status, body := h.do(h.memberA, false, http.MethodPost, "/api/v1/relationships/suggestions/approve-all", nil); status != http.StatusOK {
		t.Fatalf("approve-all = %d (body %.200s)", status, body)
	}
	var sa, sb string
	_ = h.db.QueryRow(`SELECT status FROM relationship_suggestions WHERE id = $1`, r.suggAA.String()).Scan(&sa)
	_ = h.db.QueryRow(`SELECT status FROM relationship_suggestions WHERE id = $1`, r.suggAB.String()).Scan(&sb)
	if sa != "approved" || sb != "pending" {
		t.Errorf("approve-all by memberA: A1->A2 %s (want approved), A1->B1 %s (want pending)", sa, sb)
	}
}

// The duplicate-review queue is readable with assets:read (the web route and
// the asset overview show it to every reader); acting on it needs
// assets:delete.
func TestDataScope_DedupReviewPermissions(t *testing.T) {
	h := newDSHarness(t)
	r := h.seedSubresources()
	call := func(perms, method, path string) int {
		req, err := http.NewRequestWithContext(context.Background(), method, h.srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Test-User", h.memberFull.String())
		req.Header.Set("X-Test-Perms", perms)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	read := permission.AssetsRead.String()
	if got := call(read, http.MethodGet, "/api/v1/assets/dedup/reviews"); got != http.StatusOK {
		t.Errorf("assets:read GET reviews = %d, want 200", got)
	}
	reject := "/api/v1/assets/dedup/reviews/" + r.reviewAA.String() + "/reject"
	if got := call(read+","+permission.AssetsWrite.String(), http.MethodPost, reject); got != http.StatusForbidden {
		t.Errorf("assets:read+write POST reject = %d, want 403", got)
	}
	if got := call(read+","+permission.AssetsDelete.String(), http.MethodPost, reject); got != http.StatusOK {
		t.Errorf("assets:delete POST reject = %d, want 200", got)
	}
}

// L-18: the group list, a group read and the group stats carry counts.
// memberA sees asset A1 of the two members, so every count they get covers A1
// only (1 asset, 1 finding), while the owner and a full-data role still get
// the whole group (2 and 2).
func TestDataScope_AssetGroupCounts_FollowReaderScope(t *testing.T) {
	h := newDSHarness(t)
	if err := postgres.NewAssetGroupRepository(&postgres.DB{DB: h.db}).RecalculateCounts(context.Background(), h.tenant, h.group); err != nil {
		t.Fatal(err)
	}
	// Findings a person wrote: nothing scanned the two assets.
	h.exec(`UPDATE findings SET source = 'manual' WHERE tenant_id = $1`, h.tenant.String())
	g := h.group.String()
	for _, c := range []struct {
		path        string
		assets      string
		findings    string
		ownerAssets string
		ownerFinds  string
	}{
		{"/api/v1/asset-groups", `"asset_count":1`, `"finding_count":1`, `"asset_count":2`, `"finding_count":2`},
		{"/api/v1/asset-groups/" + g, `"asset_count":1`, `"finding_count":1`, `"asset_count":2`, `"finding_count":2`},
		{"/api/v1/asset-groups/stats", `"total_assets":1`, `"total_findings":1`, `"total_assets":2`, `"total_findings":2`},
		{"/api/v1/asset-groups/never-scanned", `"counts"`, `"` + g + `":1`, `"counts"`, `"` + g + `":2`},
		{"/api/v1/asset-groups/never-scanned?id=" + g, `"counts"`, `"` + g + `":1`, `"counts"`, `"` + g + `":2`},
	} {
		status, body := h.do(h.memberA, false, http.MethodGet, c.path, nil)
		if status != http.StatusOK || !strings.Contains(body, c.assets) || !strings.Contains(body, c.findings) {
			t.Errorf("memberA GET %s = %d, want %s and %s (body %.400s)", c.path, status, c.assets, c.findings, body)
		}
		for _, who := range []struct {
			name  string
			user  shared.ID
			admin bool
		}{{"owner", h.owner, true}, {"full-data role", h.memberFull, false}} {
			status, body := h.do(who.user, who.admin, http.MethodGet, c.path, nil)
			if status != http.StatusOK || !strings.Contains(body, c.ownerAssets) || !strings.Contains(body, c.ownerFinds) {
				t.Errorf("%s GET %s = %d, want %s and %s (body %.400s)", who.name, c.path, status, c.ownerAssets, c.ownerFinds, body)
			}
		}
	}
	// A member with no scope row does not see the group (research/233 D4).
	if status, body := h.do(h.memberStrict, false, http.MethodGet, "/api/v1/asset-groups/"+g, nil); status != http.StatusNotFound {
		t.Errorf("scopeless member GET group = %d, want 404 (body %.400s)", status, body)
	}
	if status, body := h.do(h.memberStrict, false, http.MethodGet, "/api/v1/asset-groups/never-scanned", nil); status != http.StatusOK || strings.Contains(body, g) {
		t.Errorf("scopeless member GET never-scanned = %d (body %.400s), want 200 without the group", status, body)
	}
	if status, _ := h.do(h.owner, true, http.MethodGet, "/api/v1/asset-groups/never-scanned?id=x", nil); status != http.StatusBadRequest {
		t.Errorf("GET never-scanned with a malformed id = %d, want 400", status)
	}
}

// The grouped related-assets view counts out-of-scope neighbors without
// naming them, and a name search never narrows that count (it would let a
// scoped member probe the names of assets outside their scope).
func TestDataScope_RelatedGroups_CountHiddenNeighbors(t *testing.T) {
	h := newDSHarness(t)
	r := h.seedSubresources()
	base := "/api/v1/assets/" + h.assetA.String() + "/relationships/groups"

	type groupsBody struct {
		Groups []struct {
			Type, Direction string
			Total           int64
			Items           []struct {
				RelationshipID string `json:"relationship_id"`
			}
		}
		Total       int64 `json:"total"`
		HiddenCount int64 `json:"hidden_count"`
	}
	get := func(user shared.ID, admin bool, path string) (int, groupsBody, string) {
		status, body := h.do(user, admin, http.MethodGet, path, nil)
		var g groupsBody
		_ = json.Unmarshal([]byte(body), &g)
		return status, g, body
	}

	status, g, body := get(h.memberA, false, base)
	if status != http.StatusOK || g.Total != 1 || g.HiddenCount != 1 || dsLeaksB(body) {
		t.Fatalf("memberA groups = %d total=%d hidden=%d, want 200, 1 visible, 1 hidden, no B marker (body %.300s)", status, g.Total, g.HiddenCount, body)
	}
	if len(g.Groups) != 1 || g.Groups[0].Type != "depends_on" || g.Groups[0].Direction != "outgoing" ||
		len(g.Groups[0].Items) != 1 || g.Groups[0].Items[0].RelationshipID != r.relAA.String() {
		t.Errorf("memberA groups = %+v, want one outgoing depends_on group with A1->A2", g.Groups)
	}

	// Searching for the hidden neighbor's name: no row, same hidden count.
	_, g, body = get(h.memberA, false, base+"?q=dsb-b1")
	if g.Total != 0 || g.HiddenCount != 1 || dsLeaksB(body) {
		t.Errorf("memberA search for B1: total=%d hidden=%d (body %.300s), want 0 and 1", g.Total, g.HiddenCount, body)
	}

	// Owner and a full-data role see both neighbors and nothing hidden.
	for _, who := range []struct {
		name  string
		user  shared.ID
		admin bool
	}{{"owner", h.owner, true}, {"full-data role", h.memberFull, false}} {
		if _, g, body := get(who.user, who.admin, base); g.Total != 2 || g.HiddenCount != 0 {
			t.Errorf("%s groups total=%d hidden=%d, want 2 and 0 (body %.300s)", who.name, g.Total, g.HiddenCount, body)
		}
	}

	// One group, paged: type and direction select it.
	if _, g, _ := get(h.owner, true, base+"?type=depends_on&direction=outgoing&limit=1&offset=1"); len(g.Groups) != 1 || g.Groups[0].Total != 2 || len(g.Groups[0].Items) != 1 {
		t.Errorf("owner page 2 of depends_on = %+v, want total 2 and 1 row", g.Groups)
	}

	// The out-of-scope asset itself, an unknown asset and another tenant's
	// asset all answer 404.
	other := shared.NewID()
	otherAsset := shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other.String(), "ds-other-"+other.String())
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'dsb-SECRET-other-tenant.example.com', 'domain', 'public', 'high')`,
		otherAsset.String(), other.String())
	for _, c := range []struct {
		user  shared.ID
		admin bool
		asset shared.ID
	}{{h.memberA, false, h.assetB}, {h.memberA, false, shared.NewID()}, {h.owner, true, otherAsset}} {
		if status, body := h.do(c.user, c.admin, http.MethodGet, "/api/v1/assets/"+c.asset.String()+"/relationships/groups", nil); status != http.StatusNotFound || dsLeaksB(body) {
			t.Errorf("groups of %s = %d, want 404 (body %.200s)", c.asset, status, body)
		}
	}

	// Bad input is refused, not ignored.
	for _, q := range []string{"?type=owned_by_nobody", "?direction=sideways", "?limit=-1", "?offset=x"} {
		if status, _ := h.do(h.owner, true, http.MethodGet, base+q, nil); status != http.StatusBadRequest {
			t.Errorf("groups%s = %d, want 400", q, status)
		}
	}
}

// --- Technologies (RFC-112) ------------------------------------------------

// The technology filter options and the technology filters see only the
// assets the caller may list: a scoped member never learns a technology only
// an out-of-scope asset runs, and filtering by it lists nothing.
func TestDataScope_TechnologyFacetsAndFilters(t *testing.T) {
	h := newDSHarness(t)
	now := time.Now().UTC()
	for _, row := range []struct {
		asset     shared.ID
		key, name string
		category  string
	}{
		{h.assetA, "nginx", "nginx", "web_server"},
		{h.assetA, "hsts", "HSTS", "security_header"},
		{h.assetB, "dsb-secret-cms", "dsB-SECRET-CMS", "framework"},
		{h.assetB, "nginx", "nginx", "web_server"},
	} {
		h.exec(`INSERT INTO asset_technologies (tenant_id, asset_id, name_key, name, category, first_seen, last_seen)
			VALUES ($1, $2, $3, $4, $5, $6, $6)`, h.tenant.String(), row.asset.String(), row.key, row.name, row.category, now)
	}

	status, body := h.do(h.memberA, false, http.MethodGet, "/api/v1/assets/technologies", nil)
	if status != http.StatusOK {
		t.Fatalf("memberA facets = %d %.200s", status, body)
	}
	if strings.Contains(body, "dsB-SECRET") {
		t.Fatalf("memberA sees an out-of-scope technology: %s", body)
	}
	if !strings.Contains(body, `"key":"nginx"`) || !strings.Contains(body, `"asset_count":1`) {
		t.Fatalf("memberA facets: %s", body)
	}
	status, body = h.do(h.owner, true, http.MethodGet, "/api/v1/assets/technologies?q=SECRET", nil)
	if status != http.StatusOK || !strings.Contains(body, "dsB-SECRET-CMS") {
		t.Fatalf("owner facets = %d %s", status, body)
	}

	// Filters: by name and by category, scoped like the list.
	status, body = h.do(h.memberA, false, http.MethodGet, "/api/v1/assets?technology=DSB-SECRET-CMS", nil)
	if status != http.StatusOK || strings.Contains(body, h.assetB.String()) || !strings.Contains(body, `"total":0`) {
		t.Fatalf("memberA filtered by an out-of-scope technology = %d %.300s", status, body)
	}
	status, body = h.do(h.owner, true, http.MethodGet, "/api/v1/assets?technology=dsb-secret-cms", nil)
	if status != http.StatusOK || !strings.Contains(body, h.assetB.String()) || strings.Contains(body, h.assetA.String()) {
		t.Fatalf("owner filtered by technology = %d %.300s", status, body)
	}
	status, body = h.do(h.owner, true, http.MethodGet, "/api/v1/assets?technology_category=security_header", nil)
	if status != http.StatusOK || !strings.Contains(body, h.assetA.String()) || strings.Contains(body, h.assetB.String()) {
		t.Fatalf("owner filtered by category = %d %.300s", status, body)
	}
	// An unknown category is a 400, an over-long search too.
	if status, _ := h.do(h.owner, true, http.MethodGet, "/api/v1/assets/technologies?category=bogus", nil); status != http.StatusBadRequest {
		t.Fatalf("bogus category = %d", status)
	}
	if status, _ := h.do(h.owner, true, http.MethodGet, "/api/v1/assets/technologies?q="+strings.Repeat("x", 200), nil); status != http.StatusBadRequest {
		t.Fatalf("long search = %d", status)
	}
}
