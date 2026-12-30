package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// "Owners set up their own sign-in" through the console routes: any
// administrator reads, only the Platform owner answers, allowing it needs a
// fresh code and a reason, keeping it off needs neither, and no organization's
// token reaches it.
func TestAdminOrganizationSetup_Routes_DB(t *testing.T) {
	const path = "/api/v1/admin/settings/organization-setup"
	wire := func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		ps := handler.NewAdminPlatformSettingsHandler(postgres.NewAdminRepository(db), logger.NewNop())
		ps.OrganizationSetup = organizationsetup.NewService(postgres.NewPlatformSettingRepository(db),
			consolesetting.NewRecorder(postgres.NewAuditLogRepository(db), nil, "OpenCTEM", nil))
		ps.OrganizationAudit = auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop())
		ps.OrganizationIDs = postgres.NewTenantRepository(db)
		hs.AdminPlatformSettings = ps
	}
	h := newChainHarness(t, wire)
	clear := func() { h.exec(`DELETE FROM platform_settings WHERE key = $1`, organizationsetup.SettingKey) }
	clear()
	t.Cleanup(clear)
	h.exec(`INSERT INTO platform_settings (key, value, version, source, updated_at)
		VALUES ($1, '{"owners": false, "asked": false}', 1, 'migration', now())`, organizationsetup.SettingKey)

	type answer struct {
		Owners      bool `json:"owners"`
		NeedsAnswer bool `json:"needs_answer"`
		Version     int  `json:"version"`
	}
	read := func(c *consoleAdmin) answer {
		t.Helper()
		code, body := c.do(http.MethodGet, path, nil, true)
		var got answer
		if err := json.Unmarshal([]byte(body), &got); err != nil || code != http.StatusOK {
			t.Fatalf("read: %d %s", code, body)
		}
		return got
	}
	allow := map[string]any{"owners": true, "reason": "owners asked for it", "version": 2}
	org := h.organization(1)
	inOrganizationLog := func() (n int) {
		t.Helper()
		if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1
			AND action = 'sso.owner_setup_changed'`, org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	reader := h.newAdmin(admin.AdminRoleReadonly)
	reader.verify()
	if got := read(reader); got != (answer{NeedsAnswer: true, Version: 1}) {
		t.Fatalf("after an upgrade: %+v", got)
	}
	for _, role := range []admin.AdminRole{admin.AdminRoleReadonly, admin.AdminRoleOpsAdmin} {
		c := newChainHarness(t, wire).newAdmin(role) // a server of its own: signing in is rate limited
		c.verify()
		c.autoStepUp = true
		if code, _ := c.do(http.MethodPut, path, allow, true); code != http.StatusForbidden {
			t.Fatalf("%s changed it: %d", role, code)
		}
		if code, _ := c.do(http.MethodPost, path+"/keep", nil, true); code != http.StatusForbidden {
			t.Fatalf("%s answered the question: %d", role, code)
		}
	}

	root := h.newAdmin(admin.AdminRoleSuperAdmin)
	root.verify()
	root.closeStepUpWindow()
	if code, body := root.do(http.MethodPost, path+"/keep", nil, true); code != http.StatusOK {
		t.Fatalf("keep: %d %s", code, body)
	}
	if got := read(reader); got != (answer{Version: 2}) {
		t.Fatalf("after keeping it: %+v", got)
	}
	if code, _ := root.do(http.MethodPost, path+"/keep", nil, true); code != http.StatusConflict {
		t.Fatalf("answered twice: %d, want 409", code)
	}
	// Also inside the step-up window: this one asks for a code every time.
	if code, _ := root.do(http.MethodPut, path, allow, true); code != http.StatusUnauthorized {
		t.Fatalf("without a fresh confirmation: %d", code)
	}
	root.autoStepUp = true
	if code, _ := root.do(http.MethodPut, path, map[string]any{"owners": true, "version": 2}, true); code != http.StatusBadRequest {
		t.Fatalf("without a reason: %d", code)
	}
	if got := read(reader); got != (answer{Version: 2}) {
		t.Fatalf("a refused change stored something: %+v", got)
	}
	root.resetReplayGuard()
	if code, body := root.do(http.MethodPut, path, allow, true); code != http.StatusOK {
		t.Fatalf("allow: %d %s", code, body)
	}
	if got := read(reader); got != (answer{Owners: true, Version: 3}) {
		t.Fatalf("after the answer: %+v", got)
	}
	root.resetReplayGuard()
	if code, _ := root.do(http.MethodPut, path, allow, true); code != http.StatusConflict {
		t.Fatalf("a stale form: %d, want 409", code)
	}

	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM admin_audit_logs WHERE admin_id = $1
		AND action = $2 AND severity = 'critical'`, root.a.ID().String(), organizationsetup.ActionChanged).Scan(&n); err != nil || n != 1 {
		t.Fatalf("admin audit rows: %d %v, want 1", n, err)
	}
	// The organizations' logs follow the answer; keeping it wrote nothing there.
	for end := time.Now().Add(30 * time.Second); inOrganizationLog() == 0 && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	if n := inOrganizationLog(); n != 1 {
		t.Fatalf("%d entries in the organization's log, want 1", n)
	}

	token := h.tenantToken(org, "owner")
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, h.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
		t.Fatalf("an organization owner's token read it: %d", res.StatusCode)
	}
}
