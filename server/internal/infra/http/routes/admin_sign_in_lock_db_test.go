package routes

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/scim"
	"github.com/openctemio/openctem/server/internal/app/signinlock"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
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
	nobody := "/api/v1/admin/tenants/" + shared.NewID().String() + "/sso/"
	for path, body := range map[string]map[string]any{
		"lock":   reason,
		"unlock": {"reason": "the directory is safe", "locked_at": "2026-01-02T03:04:05Z"},
	} {
		if code, got := root.do(http.MethodPost, nobody+path, body, true); code != http.StatusNotFound || !strings.Contains(strings.ToLower(got), "organization not found") {
			t.Errorf("%s of an organization that does not exist: %d %s, want 404", path, code, got)
		}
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

	unlock := map[string]any{"reason": "the directory is safe", "locked_at": lock.At}
	if code, _ := reader.do(http.MethodPost, base+"unlock", unlock, true); code != http.StatusForbidden {
		t.Errorf("a read-only administrator unlocked: %d", code)
	}
	for name, tc := range map[string]struct {
		body map[string]any
		want int
	}{
		"without the lock it saw": {map[string]any{"reason": "the directory is safe"}, http.StatusBadRequest},
		"another lock":            {map[string]any{"reason": "the directory is safe", "locked_at": "2026-01-02T03:04:05Z"}, http.StatusConflict},
	} {
		if code, body := root.do(http.MethodPost, base+"unlock", tc.body, true); code != tc.want {
			t.Errorf("%s: %d %s, want %d", name, code, body, tc.want)
		}
	}
	if code, body := root.do(http.MethodPost, base+"unlock", unlock, true); code != http.StatusOK {
		t.Fatalf("unlock: %d %s", code, body)
	}
	if code, _ := root.do(http.MethodPost, base+"unlock", unlock, true); code != http.StatusConflict {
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
	signInLockEntriesAreUnnamed(h, org, root, reason["reason"].(string), 2)
}

// signInLockEntriesAreUnnamed checks the organization's entries about the sign-in
// lock: they give the reason and say a platform administrator did it, never who, from
// which address or with which browser. The platform's own log has all three.
func signInLockEntriesAreUnnamed(h *chainHarness, org string, by *consoleAdmin, reason string, want int) {
	h.t.Helper()
	var entries, unnamed, explained, holding int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*), count(*) FILTER (WHERE actor_email = $2 AND actor_id IS NULL AND actor_ip IS NULL AND actor_agent IS NULL),
			count(*) FILTER (WHERE metadata->>'reason' = $3),
			count(*) FILTER (WHERE strpos(row_to_json(a)::text, $4) + strpos(row_to_json(a)::text, $5) + strpos(row_to_json(a)::text, '127.0.0.1') + strpos(row_to_json(a)::text, 'Go-http-client') > 0)
		FROM audit_logs a WHERE tenant_id = $1 AND action IN ('sso.connection_turned_off', 'sso.locked', 'sso.unlocked')`,
		org, auditapp.PlatformActor, reason, by.a.Email(), by.a.ID().String()).Scan(&entries, &unnamed, &explained, &holding); err != nil {
		h.t.Fatal(err)
	}
	if entries != want || unnamed != want || explained == 0 || holding != 0 {
		h.t.Errorf("%d entries in the organization's log, %d without the person, %d with the reason, %d that hold something about them; want %d, %d, some, 0",
			entries, unnamed, explained, holding, want, want)
	}
	var full int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM admin_audit_logs WHERE resource_id = $1 AND admin_email = $2 AND ip_address = '127.0.0.1' AND user_agent LIKE 'Go-http-client%'
		AND action IN ('organization.sso_connection_turned_off', 'organization.sso_locked', 'organization.sso_unlocked')`, org, by.a.Email()).Scan(&full); err != nil || full != want {
		h.t.Errorf("%d entries with the person in the platform's log, %v; want %d", full, err, want)
	}
}

// Locking by itself needs what turning off needs, and is refused while a connection
// is on.
func TestLockSetup_RightsAndRefusals(t *testing.T) {
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		hs.AdminSignInLock = handler.NewAdminSignInLockHandler(signinlock.NewService(signinlock.Deps{
			Store: postgres.NewSSOLockRepository(db), Usage: postgres.NewConnectionUsageRepository(db),
			PlatformLog: postgres.NewAuditLogRepository(db), OrganizationLog: auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop()),
		}, logger.NewNop()), postgres.NewAdminRepository(db), logger.NewNop())
	})
	org := h.organization(1)
	h.exec(`INSERT INTO tenant_identity_providers (id, tenant_id, provider, display_name, client_id, client_secret_encrypted, tenant_identifier, is_active)
		VALUES ($1, $2, 'entra_id', 'Corp', 'client', 'secret', '11111111-2222-4333-8444-555555555555', true)`, uuid.NewString(), org)
	path := "/api/v1/admin/tenants/" + org + "/sso/lock"
	reason := map[string]any{"reason": "the directory was taken over"}

	reader := h.newAdmin(admin.AdminRoleReadonly)
	reader.verify()
	reader.autoStepUp = true
	if code, _ := reader.do(http.MethodPost, path, reason, true); code != http.StatusForbidden {
		t.Errorf("a read-only administrator: %d", code)
	}
	root := h.newAdmin(admin.AdminRoleSuperAdmin)
	root.verify()
	if code, _ := root.do(http.MethodPost, path, reason, true); code != http.StatusUnauthorized {
		t.Errorf("without a fresh code: %d", code)
	}
	root.autoStepUp = true
	if code, _ := root.do(http.MethodPost, path, map[string]any{}, true); code != http.StatusBadRequest {
		t.Errorf("without a reason: %d", code)
	}
	if code, body := root.do(http.MethodPost, path, reason, true); code != http.StatusConflict {
		t.Errorf("with a connection on: %d %s", code, body)
	}
	h.exec(`UPDATE tenant_identity_providers SET is_active = false WHERE tenant_id = $1`, org)
	if code, body := root.do(http.MethodPost, path, reason, true); code != http.StatusOK || !strings.Contains(body, `"signed_out":0`) {
		t.Fatalf("lock: %d %s", code, body)
	}
	if code, body := root.do(http.MethodGet, path, nil, false); code != http.StatusOK || !strings.Contains(body, `"locked":true`) {
		t.Errorf("after it: %d %s", code, body)
	}
	if code, _ := root.do(http.MethodPost, path, reason, true); code != http.StatusConflict {
		t.Errorf("locked twice: %d, want 409", code)
	}
	signInLockEntriesAreUnnamed(h, org, root, reason["reason"].(string), 1)
}

// The directory's provisioning token of a locked organization is told to try again
// later, whatever it asks. Another organization's goes on.
func TestLockedOrganization_ProvisioningPauses(t *testing.T) {
	var tokens *scim.TokenService
	var locks *postgres.SSOLockRepository
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		locks = postgres.NewSSOLockRepository(db)
		tokens = scim.NewTokenService(postgres.NewScimTokenRepository(db), "test-pepper", logger.NewNop())
		tenants := postgres.NewTenantRepository(db)
		hs.SCIM = handler.NewSCIMHandler(scim.NewProvisioningService(postgres.NewUserRepository(db), tenants, nil, logger.NewNop()), logger.NewNop())
		hs.SCIMAuth = middleware.SCIMAuthWithFeature(tokens, locks, nil)
	})
	ctx := context.Background()
	locked, other := h.organization(1), h.organization(1)
	mint := func(org string) string {
		t.Helper()
		got, err := tokens.Mint(ctx, shared.MustIDFromString(org), "directory", nil, 30)
		if err != nil {
			t.Fatal(err)
		}
		return got.Plaintext
	}
	ask := func(token, method, path string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, h.srv.URL+"/scim/v2"+path, strings.NewReader(`{"userName":"new@example.test","active":true}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/scim+json")
		res, err := h.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res, string(body)
	}
	lockedToken, otherToken := mint(locked), mint(other)
	if res, body := ask(lockedToken, http.MethodGet, "/Users"); res.StatusCode != http.StatusOK {
		t.Fatalf("before the lock: %d %s", res.StatusCode, body)
	}
	if _, err := locks.Lock(ctx, ssolock.LockRequest{TenantID: shared.MustIDFromString(locked), Reason: "r", By: shared.NewID(), At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	for _, r := range [][2]string{
		{http.MethodGet, "/ServiceProviderConfig"}, {http.MethodGet, "/Users"}, {http.MethodPost, "/Users"},
		{http.MethodGet, "/Users/" + id}, {http.MethodPut, "/Users/" + id}, {http.MethodPatch, "/Users/" + id}, {http.MethodDelete, "/Users/" + id},
		{http.MethodGet, "/Groups"}, {http.MethodPost, "/Groups"}, {http.MethodPatch, "/Groups/" + id},
	} {
		res, body := ask(lockedToken, r[0], r[1])
		if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" ||
			!strings.Contains(body, "urn:ietf:params:scim:api:messages:2.0:Error") {
			t.Errorf("%s %s: %d, Retry-After %q, %s", r[0], r[1], res.StatusCode, res.Header.Get("Retry-After"), body)
		}
	}
	var n int
	if err := h.db.QueryRowContext(ctx, `SELECT count(*) FROM tenant_members WHERE tenant_id = $1`, locked).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d members, %v; want none", n, err)
	}
	if res, body := ask(otherToken, http.MethodGet, "/Users"); res.StatusCode != http.StatusOK {
		t.Errorf("another organization: %d %s", res.StatusCode, body)
	}
	if res, _ := ask("oct_scim_none", http.MethodGet, "/Users"); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("an unknown token: %d, want 401", res.StatusCode)
	}
}
