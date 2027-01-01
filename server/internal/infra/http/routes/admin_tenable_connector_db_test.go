package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/app/platformchange"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const tenableConnectorRoute = "/api/v1/admin/settings/tenable-connector"

func tenableConnectorHarness(t *testing.T) *chainHarness {
	t.Helper()
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		sensors := postgres.NewSensorRepository(db)
		audit := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		svc := bundledconnector.NewService(postgres.NewPlatformSettingRepository(db),
			postgres.NewSensorPairingRepository(db), sensors, postgres.NewSensorGrantRepository(db),
			postgres.NewTenantRepository(db), audit, log)
		svc.SetRetirer(bundledconnector.NewRetirer(postgres.NewCommandRepository(db),
			sensorapp.NewSensorService(sensors, audit, log)))
		ps := handler.NewAdminPlatformSettingsHandler(postgres.NewAdminRepository(db), log)
		ps.TenableConnector = svc
		ps.TenableAudit = consolesetting.NewRecorder(postgres.NewAuditLogRepository(db), nil, "OpenCTEM", nil)
		ps.PlatformChanges = platformchange.NewRecorder(audit, log)
		ps.TenableIntegrations = postgres.NewIntegrationRepository(db)
		hs.AdminPlatformSettings = ps
	})
	clearSetting := func() { h.exec(`DELETE FROM platform_settings WHERE key = $1`, bundledconnector.SettingKey) }
	clearSetting()
	t.Cleanup(clearSetting)
	return h
}

// Only a platform owner with a fresh step-up names the organization the
// platform's connector serves. Naming another one takes the connector from
// the first at once: its open connector job is canceled, the connector is
// revoked, and its own log says the platform did it without saying who.
func TestAdminTenableConnector_Routes_DB(t *testing.T) {
	h := tenableConnectorHarness(t)
	ctx := context.Background()

	owner := h.newAdmin(admin.AdminRoleSuperAdmin)
	owner.verify()
	reader := h.newAdmin(admin.AdminRoleReadonly)
	reader.verify()

	orgA, orgB := h.organization(0), h.organization(0)
	sensorID, commandID := uuid.NewString(), uuid.NewString()
	h.exec(`INSERT INTO sensors (id, tenant_id, name, type, status, health, execution_mode, api_key_hash, api_key_prefix, scope)
	        VALUES ($1, $2, $3, 'worker', 'active', 'unknown', 'daemon', $4, 'octs_org', 'organization')`,
		sensorID, orgA, "platform-tenable-sc-"+sensorID[:8], "hash-"+sensorID)
	h.exec(`INSERT INTO commands (id, tenant_id, sensor_id, type, payload, status)
	        VALUES ($1, $2, $3, 'connector_sync', '{}'::jsonb, 'pending')`, commandID, orgA, sensorID)
	t.Cleanup(func() {
		h.exec(`DELETE FROM commands WHERE tenant_id = $1`, orgA)
		h.exec(`DELETE FROM sensors WHERE id = $1`, sensorID)
	})

	if code, body := reader.do(http.MethodGet, tenableConnectorRoute, nil, false); code != http.StatusOK ||
		!strings.Contains(body, `"state":"not_installed"`) {
		t.Fatalf("read: %d %s", code, body)
	}
	seeded, err := consolesetting.NewStore[bundledconnector.Setting](
		postgres.NewPlatformSettingRepository(&postgres.DB{DB: h.db}), bundledconnector.SettingKey).
		Put(ctx, bundledconnector.Setting{TenantID: orgA, TokenID: uuid.NewString(), SensorID: sensorID, Named: true},
			0, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}

	toB := map[string]any{"organization_id": orgB, "version": seeded.Version}
	reader.autoStepUp = true
	if code, _ := reader.do(http.MethodPut, tenableConnectorRoute, toB, true); code != http.StatusForbidden {
		t.Fatalf("a read-only administrator named an organization: %d", code)
	}
	tok := h.tenantToken(orgB, "owner")
	for _, m := range []string{http.MethodGet, http.MethodPut} {
		if code := h.raw(m, tenableConnectorRoute+"/", map[string]string{"Authorization": "Bearer " + tok}); code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatalf("tenant token reached %s: %d", m, code)
		}
	}
	owner.closeStepUpWindow()
	if code, body := owner.do(http.MethodPut, tenableConnectorRoute, toB, true); code != http.StatusUnauthorized || !strings.Contains(body, "ADMIN_STEP_UP_REQUIRED") {
		t.Fatalf("named without a fresh code: %d %s", code, body)
	}

	owner.autoStepUp = true
	stale := map[string]any{"organization_id": orgB, "version": seeded.Version + 7}
	if code, body := owner.do(http.MethodPut, tenableConnectorRoute, stale, true); code != http.StatusConflict {
		t.Fatalf("stale version: %d %s", code, body)
	}
	unknown := map[string]any{"organization_id": uuid.NewString(), "version": seeded.Version}
	if code, body := owner.do(http.MethodPut, tenableConnectorRoute, unknown, true); code != http.StatusBadRequest {
		t.Fatalf("unknown organization: %d %s", code, body)
	}

	code, body := owner.do(http.MethodPut, tenableConnectorRoute, toB, true)
	if code != http.StatusOK || !strings.Contains(body, orgB) || !strings.Contains(body, `"state":"waiting_connector"`) {
		t.Fatalf("name B: %d %s", code, body)
	}

	var commandStatus, sensorStatus string
	if err := h.db.QueryRowContext(ctx, `SELECT status FROM commands WHERE tenant_id = $1 AND id = $2`, orgA, commandID).Scan(&commandStatus); err != nil {
		t.Fatal(err)
	}
	if err := h.db.QueryRowContext(ctx, `SELECT status FROM sensors WHERE id = $1`, sensorID).Scan(&sensorStatus); err != nil {
		t.Fatal(err)
	}
	if commandStatus != "canceled" || sensorStatus != "revoked" {
		t.Fatalf("A's connector: command %s, sensor %s", commandStatus, sensorStatus)
	}
	for _, org := range []string{orgA, orgB} {
		var entries, naming int
		if err := h.db.QueryRowContext(ctx, `
			SELECT count(*), count(*) FILTER (WHERE actor_email LIKE '%auditchain-admin-%')
			FROM audit_logs WHERE tenant_id = $1 AND action = 'platform.setting_changed'`, org).Scan(&entries, &naming); err != nil {
			t.Fatal(err)
		}
		if entries != 1 || naming != 0 {
			t.Fatalf("organization log: %d entries, %d name the administrator", entries, naming)
		}
	}
	var platformRows int
	if err := h.db.QueryRowContext(ctx, `SELECT count(*) FROM admin_audit_logs WHERE action = $1 AND admin_email = $2`,
		bundledconnector.ActionChosen, owner.a.Email()).Scan(&platformRows); err != nil {
		t.Fatal(err)
	}
	if platformRows != 1 {
		t.Fatalf("platform audit rows: %d", platformRows)
	}
	assertConnectorChangeAudited(t, h, owner.a.Email(), orgA, orgB)
}

// The newest platform audit entry of a change of the named organization names
// both the one that got the connector and the one that had it.
func assertConnectorChangeAudited(t *testing.T, h *chainHarness, email, previous, next string) {
	t.Helper()
	var gotPrevious, gotNext string
	if err := h.db.QueryRowContext(context.Background(), `
		SELECT coalesce(request_body->>'previous_organization_id', ''), coalesce(request_body->>'organization_id', '')
		FROM admin_audit_logs WHERE action = $1 AND admin_email = $2 ORDER BY created_at DESC LIMIT 1`,
		bundledconnector.ActionChosen, email).Scan(&gotPrevious, &gotNext); err != nil {
		t.Fatal(err)
	}
	if gotPrevious != previous || gotNext != next {
		t.Fatalf("audit entry: previous %q (want %q), organization %q (want %q)", gotPrevious, previous, gotNext, next)
	}
}

// An upgrade can leave the connector "previously used" by A and serving
// nobody. Naming B replaces A in the setting, so the entry keeps A.
func TestAdminTenableConnector_PreviouslyUsedStaysOnRecord_DB(t *testing.T) {
	h := tenableConnectorHarness(t)
	owner := h.newAdmin(admin.AdminRoleSuperAdmin)
	owner.verify()
	owner.autoStepUp = true

	orgA, orgB := h.organization(0), h.organization(0)
	sensorID, commandID := uuid.NewString(), uuid.NewString()
	h.exec(`INSERT INTO sensors (id, tenant_id, name, type, status, health, execution_mode, api_key_hash, api_key_prefix, scope)
	        VALUES ($1, $2, $3, 'worker', 'active', 'unknown', 'daemon', $4, 'octs_org', 'organization')`,
		sensorID, orgA, "platform-tenable-sc-"+sensorID[:8], "hash-"+sensorID)
	h.exec(`INSERT INTO commands (id, tenant_id, sensor_id, type, payload, status)
	        VALUES ($1, $2, $3, 'connector_sync', '{}'::jsonb, 'pending')`, commandID, orgA, sensorID)
	t.Cleanup(func() {
		h.exec(`DELETE FROM commands WHERE tenant_id = $1`, orgA)
		h.exec(`DELETE FROM sensors WHERE id = $1`, sensorID)
	})
	seeded, err := consolesetting.NewStore[bundledconnector.Setting](
		postgres.NewPlatformSettingRepository(&postgres.DB{DB: h.db}), bundledconnector.SettingKey).
		Put(context.Background(), bundledconnector.Setting{TenantID: orgA, SensorID: sensorID}, 0, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	code, body := owner.do(http.MethodPut, tenableConnectorRoute,
		map[string]any{"organization_id": orgB, "version": seeded.Version}, true)
	if code != http.StatusOK {
		t.Fatalf("name B: %d %s", code, body)
	}
	assertConnectorChangeAudited(t, h, owner.a.Email(), orgA, orgB)

	var commandStatus, sensorStatus, revoked string
	if err := h.db.QueryRowContext(context.Background(), `SELECT c.status, s.status FROM commands c
		JOIN sensors s ON s.id = c.sensor_id AND s.tenant_id = c.tenant_id
		WHERE c.tenant_id = $1 AND c.id = $2`, orgA, commandID).Scan(&commandStatus, &sensorStatus); err != nil {
		t.Fatal(err)
	}
	if err := h.db.QueryRowContext(context.Background(), `SELECT coalesce(request_body->>'previous_connector_revoked', '')
		FROM admin_audit_logs WHERE action = $1 AND admin_email = $2 ORDER BY created_at DESC LIMIT 1`,
		bundledconnector.ActionChosen, owner.a.Email()).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if commandStatus != "canceled" || sensorStatus != "revoked" || revoked != "true" {
		t.Fatalf("A's connector: command %s, sensor %s, audit revoked %s", commandStatus, sensorStatus, revoked)
	}
}

// Another organization cannot tell whether somebody is named: its placement
// answer is the same bytes with nobody named and with another one named.
func TestTenableConnector_PlacementHidesTheNamedOrganization_DB(t *testing.T) {
	var svc *bundledconnector.Service
	h := newChainHarness(t, func(_ *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		svc = bundledconnector.NewService(postgres.NewPlatformSettingRepository(db),
			postgres.NewSensorPairingRepository(db), postgres.NewSensorRepository(db),
			postgres.NewSensorGrantRepository(db), postgres.NewTenantRepository(db),
			auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log)
	})
	forget := func() { h.exec(`DELETE FROM platform_settings WHERE key = $1`, bundledconnector.SettingKey) }
	forget()
	t.Cleanup(forget)
	orgA, orgB := h.organization(0), h.organization(0)
	ih := &handler.IntegrationHandler{}
	ih.SetBundledConnector(svc)
	store := consolesetting.NewStore[bundledconnector.Setting](
		postgres.NewPlatformSettingRepository(&postgres.DB{DB: h.db}), bundledconnector.SettingKey)

	version := 0
	answerForB := func(set bundledconnector.Setting) string {
		meta, err := store.Put(context.Background(), set, version, shared.NewID())
		if err != nil {
			t.Fatal(err)
		}
		version = meta.Version
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/integrations/tenable-sc/placement", nil)
		req = req.WithContext(context.WithValue(req.Context(), middleware.TenantIDKey, orgB))
		rec := httptest.NewRecorder()
		ih.TenableSCPlacement(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("placement: %d %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}

	nobody := answerForB(bundledconnector.Setting{TokenID: uuid.NewString()})
	named := answerForB(bundledconnector.Setting{TenantID: orgA, TokenID: uuid.NewString(), Named: true})
	if nobody != named || !strings.Contains(named, bundledconnector.ReasonNotOffered) {
		t.Fatalf("B can tell: nobody named %q, A named %q", nobody, named)
	}
}
