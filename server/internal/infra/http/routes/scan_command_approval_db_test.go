package routes

import (
	"context"
	"net/http"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scangov"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// A scan command (POST /api/v1/commands, type scan) is not a run of a saved
// scan, so no approval can cover it: while the organization's scan approval
// mode is On or Strict it is refused with 409 SCAN_APPROVAL_REQUIRED, audited
// as denied, and nothing is stored. Off keeps scan commands as they were. The
// emergency run stays the way to run a scan now without its approval.
func TestScanCommands_ScanApprovalMode_DB(t *testing.T) {
	scans := &routeScans{scans: map[string]*scan.Scan{}}
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		auditSvc := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log, tenantapp.WithTenantAuditService(auditSvc))
		pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), nil, nil, nil, nil, log)
		pol.SetSettings(ts)
		repo := postgres.NewScanApprovalRepository(db)
		g := scangov.NewService(pol, ts, log)
		g.SetRequests(repo)
		g.SetApprovers(repo, nil)
		g.SetAudit(auditSvc)
		g.SetScans(scans)
		sh := handler.NewScanHandler(nil, nil, nil, validator.New(), log)
		sh.SetApprovals(handler.NewScanApprovalHandler(g, log))
		hs.Scan = sh

		gate := scanapp.NewService(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, log,
			scanapp.WithScopeExclusionFilter(scopeapp.NewService(nil, postgres.NewScopeExclusionRepository(db), nil, log)),
			scanapp.WithScanZones(postgres.NewScanZoneRepository(db), nil))
		gate.SetApprovalGate(g, repo)
		ch := handler.NewCommandHandler(commandapp.NewService(postgres.NewCommandRepository(db), log,
			commandapp.WithSensorLookup(postgres.NewSensorRepository(db))), validator.New(), log)
		ch.SetAuditService(auditSvc)
		ch.SetScanCommandGate(gate)
		hs.Command = ch
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org := h.tenant()
	owner, admin, member := h.member(org, "owner"), h.member(org, "admin"), h.member(org, "member")
	sensorID := h.sensor(org)
	scanCmd := `{"type":"scan","sensor_id":"` + sensorID + `","payload":{"scanner":"nuclei","target":"app.example.com"}}`
	stored := func() int {
		t.Helper()
		var n int
		if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM commands WHERE tenant_id = $1 AND type = 'scan'`, org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	setMode := func(mode string) {
		h.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}',
			jsonb_build_object('mode', $2::text, 'rules', '[{"id":"6b1f5d1e-6a8e-4f53-9d5a-1f3e1b2c3d4e","name":"Intrusive scans","enabled":true,"conditions":{"min_intensity":"intrusive"},"requirement":{"approvals":1}}]'::jsonb)) WHERE id = $1`, org, mode)
	}

	// Off: an administrator's scan command is accepted as before; a member
	// is still refused.
	h.expect(admin, http.MethodPost, "/api/v1/commands", scanCmd, http.StatusCreated)
	h.expect(member, http.MethodPost, "/api/v1/commands", scanCmd, http.StatusForbidden)
	if n := stored(); n != 1 {
		t.Fatalf("Off: %d scan commands stored, want 1", n)
	}

	for _, mode := range []string{"on", "strict"} {
		setMode(mode)
		for _, u := range []policyUser{owner, admin} {
			code, body := h.do(u, http.MethodPost, "/api/v1/commands", scanCmd)
			if code != http.StatusConflict || !jsonHas(body, "code", "SCAN_APPROVAL_REQUIRED") {
				t.Fatalf("%s: scan command answered %d %s, want 409 SCAN_APPROVAL_REQUIRED", mode, code, body)
			}
		}
		if n := stored(); n != 1 {
			t.Fatalf("%s: %d scan commands stored, want 1 (refused commands must not be stored)", mode, n)
		}
		// Other command types are unaffected.
		h.expect(admin, http.MethodPost, "/api/v1/commands", `{"type":"health_check","sensor_id":"`+sensorID+`"}`, http.StatusCreated)
	}
	var denied int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'command.created' AND result = 'denied'`, org).Scan(&denied); err != nil {
		t.Fatal(err)
	}
	if denied < 4 {
		t.Fatalf("%d denied command audit rows, want at least 4", denied)
	}

	// The emergency run still runs a scan that needs an approval (the
	// route asks for a critical step-up; the harness counts it as done).
	scanID := shared.NewID()
	orgID, _ := shared.IDFromString(org)
	h.exec(`INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, targets) VALUES ($1::uuid, $2, 'web pentest', 'single', 'zap', ARRAY['app.example.com'])`, scanID.String(), org)
	scans.scans[scanID.String()] = &scan.Scan{ID: scanID, TenantID: orgID, Name: "web pentest", Targets: []string{"app.example.com"}}
	h.expect(admin, http.MethodPost, "/api/v1/scans/"+scanID.String()+"/emergency-run", `{"reason":"incident response","hours":1}`, http.StatusCreated)
	var emergency int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'scan_approval.emergency_run' AND severity = 'critical'`, org).Scan(&emergency); err != nil {
		t.Fatal(err)
	}
	if emergency != 1 {
		t.Fatalf("%d critical emergency run audit rows, want 1", emergency)
	}

	// Back to Off: scan commands are accepted again.
	setMode("off")
	h.expect(admin, http.MethodPost, "/api/v1/commands", scanCmd, http.StatusCreated)
}
