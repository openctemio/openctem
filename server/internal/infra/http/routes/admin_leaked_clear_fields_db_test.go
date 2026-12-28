package routes

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/app/leakedsecretpolicy"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Every administrator reads the count; only a super admin encrypts, after the
// step-up, the backup and a reason. A refused press changes no row. No stored
// value reaches an answer, the audit log or the server log.
func TestAdminLeakedClearFields_Routes_DB(t *testing.T) {
	const path, value = "/api/v1/admin/settings/leaked-secret-storage", "planted-route-value"
	var logs bytes.Buffer
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		key := []byte("0123456789abcdef0123456789abcdef")
		cipher, err := crypto.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		log := logger.New(logger.Config{Level: "debug", Format: "json", Output: &logs})
		rec := consolesetting.NewRecorder(postgres.NewAuditLogRepository(db), nil, "OpenCTEM", log)
		ps := handler.NewAdminPlatformSettingsHandler(postgres.NewAdminRepository(db), log)
		ps.LeakedSecretStorage = leakedsecretpolicy.NewService(postgres.NewPlatformSettingRepository(db), rec, false, log)
		ps.LeakedSecretStorage.SetFieldStore(postgres.NewLeakedClearFields(db.DB, credential.NewSecretProtector(cipher, key)))
		hs.AdminPlatformSettings = ps
	})
	org, id := h.organization(0), uuid.NewString()
	h.exec(`INSERT INTO exposure_events (id, tenant_id, event_type, severity, state, title, fingerprint, source, details)
		VALUES ($1::uuid, $2, 'credential_leaked', 'high', 'active', 'old', $1::uuid::text, 'stealer_log', jsonb_build_object('extra_pass', $3::text))`, id, org, value)
	stored := func() bool {
		t.Helper()
		var in bool
		if err := h.db.QueryRowContext(context.Background(), `SELECT details::text LIKE '%' || $2 || '%' FROM exposure_events WHERE id = $1`, id, value).Scan(&in); err != nil {
			t.Fatal(err)
		}
		return in
	}
	quiet := func(body string) {
		t.Helper()
		if strings.Contains(body, value) || strings.Contains(body, id) || strings.Contains(body, org) {
			t.Fatalf("the answer names a value, an account or an organization: %s", body)
		}
	}
	body := func(backup bool, reason string) map[string]any {
		return map[string]any{"backup_made": backup, "reason": reason}
	}

	reader := h.newAdmin(admin.AdminRoleReadonly)
	reader.verify()
	code, resp := reader.do(http.MethodGet, path+"/clear-fields", nil, false)
	if quiet(resp); code != http.StatusOK || strings.Contains(resp, `"accounts":0`) || !stored() {
		t.Fatalf("count: %d %s", code, resp)
	}
	reader.autoStepUp = true
	if code, _ := reader.do(http.MethodPost, path+"/encrypt", body(true, "old import"), true); code != http.StatusForbidden || !stored() {
		t.Fatalf("a read-only administrator pressed it: %d", code)
	}

	super := h.newAdmin(admin.AdminRoleSuperAdmin)
	super.verify()
	super.closeStepUpWindow()
	if code, _ := super.do(http.MethodPost, path+"/encrypt", body(true, "old import"), true); code != http.StatusUnauthorized || !stored() {
		t.Fatalf("without the step-up: %d", code)
	}
	super.autoStepUp = true
	for name, b := range map[string]map[string]any{"backup": body(false, "old import"), "reason": body(true, " ")} {
		if code, _ := super.do(http.MethodPost, path+"/encrypt", b, true); code != http.StatusBadRequest || !stored() {
			t.Fatalf("without a %s: %d", name, code)
		}
	}
	code, resp = super.do(http.MethodPost, path+"/encrypt", body(true, "old import"), true)
	if quiet(resp); code != http.StatusOK || stored() {
		t.Fatalf("press: %d %s", code, resp)
	}
	var rows, leaked int
	if err := h.db.QueryRowContext(context.Background(), `
		SELECT count(*) FILTER (WHERE a.action = 'platform.leaked_account_fields_encrypted'),
		       count(*) FILTER (WHERE to_jsonb(a)::text LIKE '%' || $2 || '%')
		FROM admin_audit_logs a WHERE a.admin_id = $1`, super.a.ID().String(), value).Scan(&rows, &leaked); err != nil || rows != 1 || leaked != 0 {
		t.Fatalf("audit: %d rows, %d with the value, %v", rows, leaked, err)
	}
	if strings.Contains(logs.String(), value) {
		t.Fatal("the server log holds the value")
	}
}
