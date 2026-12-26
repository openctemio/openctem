package routes

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app"
	"github.com/openctemio/openctem/server/internal/app/actscope"
	"github.com/openctemio/openctem/server/internal/app/asset"
	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scangov"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	scanzoneapp "github.com/openctemio/openctem/server/internal/app/scanzone"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// scanWorldSensors: a sensor is always online, so a trigger reaches its run.
type scanWorldSensors struct{}

func (scanWorldSensors) CheckSensorAvailability(context.Context, shared.ID, string, bool) *scansvc.SensorAvailability {
	return &scansvc.SensorAvailability{HasTenantSensor: true, Available: true}
}

func (scanWorldSensors) CanUsePlatformSensors(context.Context, shared.ID) (bool, string) {
	return false, "test"
}

func (scanWorldSensors) SelectSensor(context.Context, scansvc.SelectSensorRequest) (*scansvc.SelectSensorResult, error) {
	return nil, nil
}

// scanWorldOwnership: every target is authorized, except the names in blocked.
type scanWorldOwnership struct{ blocked map[string]bool }

func (scanWorldOwnership) ActiveCheckBlocked(context.Context, shared.ID, []string) (map[string]attribution.State, error) {
	return map[string]attribution.State{}, nil
}

func (g scanWorldOwnership) BlockedTargets(_ context.Context, _ shared.ID, targets []string) (map[string]attribution.State, error) {
	out := map[string]attribution.State{}
	for _, t := range targets {
		if g.blocked[t] {
			out[t] = attribution.StateRejected
		}
	}
	return out, nil
}

func (scanWorldOwnership) TierExceeded(context.Context, shared.ID, []string, scopedom.Tier) (map[string]*scopedom.RuleRef, error) {
	return map[string]*scopedom.RuleRef{}, nil
}

func (scanWorldOwnership) UncoveredTargets(context.Context, shared.ID, []string) ([]string, error) {
	return nil, nil
}

// Names of the world's assets. The member sees scanVisible, not scanHidden.
const (
	scanVisible = "visible.scanworld.example.com"
	scanHidden  = "hidden.scanworld.example.com"
	scanBlocked = "blocked.scanworld.example.com"
)

// worldGroupStore is the real asset group repository; with readBackFails, the
// first list after a stored change fails.
type worldGroupStore struct {
	assetgroup.Repository
	readBackFails, stored bool
}

func (s *worldGroupStore) Update(ctx context.Context, tenantID shared.ID, g *assetgroup.AssetGroup) error {
	err := s.Repository.Update(ctx, tenantID, g)
	s.stored = err == nil
	return err
}

func (s *worldGroupStore) List(ctx context.Context, f assetgroup.Filter, o assetgroup.ListOptions, p pagination.Pagination) (pagination.Result[*assetgroup.AssetGroup], error) {
	fails := s.readBackFails && s.stored
	s.stored = false
	if fails {
		return pagination.Result[*assetgroup.AssetGroup]{}, errors.New("the list is not available")
	}
	return s.Repository.List(ctx, f, o, p)
}

// scanWorld is one organization with real scans, asset groups, scan approval
// and data scope behind the real routes.
type scanWorld struct {
	*authzPolicyHarness
	org, other                         string
	owner, admin, member, viewer       policyUser
	otherOwner                         policyUser
	visible, hidden                    string // asset ids
	visibleGroup, hiddenGroup, foreign string // asset group ids
	notes                              *scanNotices
	groupStore                         *worldGroupStore
}

func newScanWorld(t *testing.T) *scanWorld {
	t.Helper()
	notes, groupStore := &scanNotices{}, &worldGroupStore{}
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log, v := logger.NewNop(), validator.New()
		tenantRepo, assetRepo := postgres.NewTenantRepository(db), postgres.NewAssetRepository(db)
		auditSvc := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		enforcer := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
			return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx),
				IsOwner: middleware.IsOwner(ctx), APIKey: middleware.ReadsOnOwnScope(ctx)}
		}, log)
		enforcer.SetAdminLookup(datascope.MembershipAdminLookup(tenantRepo))
		scopeSvc := scopeapp.NewService(postgres.NewScopeTargetRepository(db), postgres.NewScopeExclusionRepository(db), assetRepo, log)

		groupStore.Repository = postgres.NewAssetGroupRepository(db)
		groups := asset.NewAssetGroupService(groupStore, log)
		groups.SetDataScope(enforcer)
		hs.AssetGroup = handler.NewAssetGroupHandler(groups, v, log).SetAuditService(auditSvc)

		scans := scansvc.NewService(postgres.NewScanRepository(db), postgres.NewScanWorkflowRepository(db),
			postgres.NewAssetGroupRepository(db), postgres.NewScanRunRepository(db), postgres.NewScanWorkflowStepRepository(db),
			postgres.NewStepRunRepository(db), postgres.NewCommandRepository(db), postgres.NewScannerTemplateRepository(db),
			postgres.NewToolRepository(db), scanWorldSensors{}, nil, log,
			scansvc.WithAuditService(app.NewScanAuditServiceAdapter(auditSvc)),
			scansvc.WithScopeExclusionFilter(scopeSvc),
			scansvc.WithAttributionGate(scanWorldOwnership{blocked: map[string]bool{scanBlocked: true}}),
			scansvc.WithActScope(actscope.New(enforcer, assetRepo, scopeSvc, postgres.NewVerifiedDomainNameRepository(db))),
		)
		scans.SetGroupReader(groups)
		scans.SetAssetSelections(selectionapp.NewService(assetRepo, enforcer), postgres.NewScanRepository(db))
		scans.SetOwnerActivity(postgres.NewAccessControlRepository(db))

		settings := tenantapp.NewTenantService(tenantRepo, log, tenantapp.WithTenantAuditService(auditSvc))
		pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), nil, nil, nil, nil, log)
		pol.SetSettings(settings)
		approvals := postgres.NewScanApprovalRepository(db)
		gov := scangov.NewService(pol, settings, log)
		gov.SetRequests(approvals)
		gov.SetApprovers(approvals, nil)
		gov.SetAudit(auditSvc)
		gov.SetNotifier(notes)
		gov.SetScans(scans)
		scans.SetApprovalGate(gov, approvals)

		sh := handler.NewScanHandler(scans, nil, nil, v, log)
		sh.SetDataScope(enforcer)
		names := handler.NewReaderNames(enforcer, postgres.NewDataScopeRepository(db))
		sh.SetReaderNames(names)
		ah := handler.NewScanApprovalHandler(gov, log)
		ah.SetReaderNames(names)
		ah.SetGroups(scans)
		sh.SetApprovals(ah)
		hs.ScanZone = handler.NewScanZoneHandler(scanzoneapp.NewService(postgres.NewScanZoneRepository(db), nil, log), scans, log)
		commands := handler.NewCommandHandler(commandapp.NewService(postgres.NewCommandRepository(db), log), v, log)
		commands.SetAuditService(auditSvc)
		commands.SetScanCommandGate(scans)
		hs.Scan, hs.DataScope, hs.Command = sh, enforcer, commands
	}
	prevGuard := dataScopeGuardMiddleware
	t.Cleanup(func() { changeAuditExtraHandlers, dataScopeGuardMiddleware = nil, prevGuard })

	w := &scanWorld{authzPolicyHarness: newChangeAuditHarness(t), notes: notes, groupStore: groupStore}
	w.org, w.other = w.tenant(), w.tenant()
	w.owner, w.admin = w.authzPolicyHarness.member(w.org, "owner"), w.authzPolicyHarness.member(w.org, "admin")
	w.member, w.viewer = w.authzPolicyHarness.member(w.org, "member"), w.authzPolicyHarness.member(w.org, "viewer")
	w.otherOwner = w.authzPolicyHarness.member(w.other, "owner")
	w.grantCustomRole(&w.member, w.org, "scans:read", "scans:write", "scans:execute", "scans:delete",
		"assets:read", "assets:groups:read", "assets:groups:write", "assets:groups:delete", "sensors:zones:read")
	w.visible, w.hidden = w.asset(scanVisible), w.asset(scanHidden)
	w.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		w.member.id, w.org, w.visible)
	w.visibleGroup, w.hiddenGroup = w.group(w.org, "World visible", w.visible), w.group(w.org, "World hidden", w.hidden)
	w.foreign = w.group(w.other, "World foreign")
	return w
}

func (w *scanWorld) asset(name string) string {
	w.t.Helper()
	id := uuid.NewString()
	w.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`,
		id, w.org, name)
	return id
}

func (w *scanWorld) group(tenant, name string, assets ...string) string {
	w.t.Helper()
	id := uuid.NewString()
	w.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, $3)`, id, tenant, name)
	for _, a := range assets {
		w.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, id, a)
	}
	return id
}

// scan saves a manual dnsx scan of targets owned by u with the given status.
func (w *scanWorld) scan(u policyUser, status string, targets ...string) string {
	w.t.Helper()
	id := uuid.NewString()
	raw, _ := json.Marshal(targets)
	w.exec(`INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, targets, status, schedule_type, sensor_preference, timeout_seconds, created_by)
		VALUES ($1::uuid, $2, 'World ' || $1::text, 'single', 'dnsx', ARRAY(SELECT jsonb_array_elements_text($3::jsonb)), $4, 'manual', 'tenant', 3600, $5)`,
		id, w.org, string(raw), status, u.id)
	return id
}

func (w *scanWorld) scanStatus(id string) string {
	w.t.Helper()
	var s string
	if err := w.db.QueryRowContext(context.Background(), `SELECT status FROM scans WHERE id = $1`, id).Scan(&s); err != nil {
		w.t.Fatal(err)
	}
	return s
}

// governance holds intrusive scans for one approval.
func (w *scanWorld) governance() {
	w.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}',
		'{"mode":"on","rules":[{"id":"6b1f5d1e-6a8e-4f53-9d5a-1f3e1b2c3d4e","name":"Intrusive scans","enabled":true,"conditions":{"min_intensity":"intrusive"},"requirement":{"approvals":1}}]}') WHERE id = $1`, w.org)
}

// intrusiveScan is a scan governance holds.
func (w *scanWorld) intrusiveScan(u policyUser, targets ...string) string {
	id := w.scan(u, "active", targets...)
	w.exec(`UPDATE scans SET intensity = 'intrusive' WHERE id = $1`, id)
	return id
}

// send is do with any 2xx expected.
func (w *scanWorld) send(u policyUser, method, path, body string) string {
	w.t.Helper()
	code, resp := w.do(u, method, path, body)
	if code < http.StatusOK || code >= http.StatusMultipleChoices {
		w.t.Fatalf("%s %s as %s: status %d (body %s)", method, path, u.role, code, resp)
	}
	return resp
}
