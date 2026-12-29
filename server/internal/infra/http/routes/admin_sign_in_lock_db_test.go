package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/signinlock"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Turning a connection off through the console routes: anyone in the console
// sees the numbers, only the sign-in permission with a fresh code and a reason
// acts, a request that says nothing about the lock locks, and another
// organization's connection is not found.
func TestEmergencyOff_CountsAndDefaultsToLocked(t *testing.T) {
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		locks, orgLog := postgres.NewSSOLockRepository(db), auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop())
		hs.AdminSignInLock = handler.NewAdminSignInLockHandler(signinlock.NewService(signinlock.Deps{
			Store: locks, Usage: postgres.NewConnectionUsageRepository(db),
			PlatformLog: postgres.NewAuditLogRepository(db), OrganizationLog: orgLog,
		}, logger.NewNop()), postgres.NewAdminRepository(db), logger.NewNop())
	})
	org, other := h.organization(1), h.organization(1)
	connect := func(tenant string) string {
		id := uuid.NewString()
		h.exec(`INSERT INTO tenant_identity_providers (id, tenant_id, provider, display_name, client_id, client_secret_encrypted, tenant_identifier, is_active)
			VALUES ($1, $2, 'entra_id', 'Corp', 'client', 'secret', '11111111-2222-4333-8444-555555555555', true)`, id, tenant)
		return id
	}
	mine, theirs := connect(org), connect(other)
	user, _ := h.supportUser(org)
	h.exec(`INSERT INTO sessions (id, user_id, access_token_hash, expires_at, last_activity_at, status, auth_method, idp_tenant_id, idp_connection_id)
		VALUES ($1, $2, $3, now() + interval '1 hour', now(), 'active', 'sso', $4, $5)`, uuid.NewString(), user, uuid.NewString(), org, mine)
	h.exec(`UPDATE tenants SET settings = '{"security": {"sso_enforced": true}}' WHERE id = $1`, org)

	base := "/api/v1/admin/tenants/" + org + "/sso/"
	off := base + "connections/" + mine + "/turn-off"
	isOn := func(id string) (on bool) {
		t.Helper()
		if err := h.db.QueryRowContext(context.Background(), `SELECT is_active FROM tenant_identity_providers WHERE id = $1`, id).Scan(&on); err != nil {
			t.Fatal(err)
		}
		return on
	}
	decode := func(body string) (got handler.ConnectionTurnOffResponse) {
		t.Helper()
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		return got
	}

	reader := h.newAdmin(admin.AdminRoleReadonly)
	reader.verify()
	reader.autoStepUp = true
	code, body := reader.do(http.MethodGet, off, nil, false)
	if got := decode(body); code != http.StatusOK || got.Numbers == nil || got.Numbers.SignedOut != 1 || got.Provider != "entra_id" || !got.Required || got.Locked {
		t.Fatalf("numbers before the click: %d %s", code, body)
	}
	if strings.Contains(body, "@") {
		t.Errorf("the numbers name somebody: %s", body)
	}
	reason := map[string]any{"reason": "the directory was taken over"}
	if code, _ := reader.do(http.MethodPost, off, reason, true); code != http.StatusForbidden {
		t.Errorf("a read-only administrator turned it off: %d", code)
	}

	root := h.newAdmin(admin.AdminRoleSuperAdmin)
	root.verify()
	// Also inside the step-up window: this one asks for a code every time.
	if code, _ := root.do(http.MethodPost, off, reason, true); code != http.StatusUnauthorized {
		t.Errorf("without a fresh code: %d", code)
	}
	root.autoStepUp = true
	if code, _ := root.do(http.MethodPost, off, map[string]any{"locked": false}, true); code != http.StatusBadRequest {
		t.Errorf("without a reason: %d", code)
	}
	if code, _ := root.do(http.MethodPost, base+"connections/"+theirs+"/turn-off", reason, true); code != http.StatusNotFound {
		t.Errorf("another organization's connection: %d, want 404", code)
	}
	if code, _ := root.do(http.MethodGet, base+"connections/"+theirs+"/turn-off", nil, false); code != http.StatusNotFound {
		t.Errorf("another organization's numbers: %d, want 404", code)
	}
	if !isOn(mine) || !isOn(theirs) {
		t.Fatal("a refused request turned a connection off")
	}

	code, body = root.do(http.MethodPost, off, reason, true)
	if got := decode(body); code != http.StatusOK || !got.Locked || got.Numbers == nil || got.Numbers.SignedOut != 1 {
		t.Fatalf("turn off: %d %s", code, body)
	}
	if isOn(mine) || !isOn(theirs) {
		t.Fatal("the wrong connection is on")
	}
	code, body = reader.do(http.MethodGet, base+"lock", nil, false)
	var lock handler.SignInLockResponse
	if err := json.Unmarshal([]byte(body), &lock); err != nil || code != http.StatusOK || !lock.Locked || lock.Reason != reason["reason"] || lock.By != root.a.Email() || lock.At == "" {
		t.Fatalf("lock: %d %s", code, body)
	}

	if code, _ := reader.do(http.MethodPost, base+"unlock", reason, true); code != http.StatusForbidden {
		t.Errorf("a read-only administrator unlocked: %d", code)
	}
	if code, body := root.do(http.MethodPost, base+"unlock", map[string]any{"reason": "the directory is safe"}, true); code != http.StatusOK {
		t.Fatalf("unlock: %d %s", code, body)
	}
	if code, _ := root.do(http.MethodPost, base+"unlock", reason, true); code != http.StatusConflict {
		t.Errorf("unlocked twice: %d, want 409", code)
	}
	if isOn(mine) {
		t.Error("unlocking turned the connection on")
	}
	for query, want := range map[string]int{
		`SELECT count(*) FROM admin_audit_logs WHERE resource_id = $1 AND severity = 'critical'
			AND action IN ('organization.sso_connection_turned_off', 'organization.sso_unlocked')`: 2,
		`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action IN ('sso.connection_turned_off', 'sso.unlocked')`: 2,
	} {
		var n int
		if err := h.db.QueryRowContext(context.Background(), query, org).Scan(&n); err != nil || n != want {
			t.Errorf("%d entries, %v; want %d: %s", n, err, want, query)
		}
	}
}
