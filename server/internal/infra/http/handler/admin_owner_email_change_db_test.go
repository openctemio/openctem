package handler

// POST /api/v1/admin/platform-users/{user_id}/owner-email: the platform
// administrator replaces the wrong e-mail of an owner who has not set a
// password yet. Exercised through the real handler, provisioning service,
// auth service and repositories. The permission, fresh step-up, rate limit
// and admin audit are route middleware (admin_permissions_test.go,
// admin_step_up_inventory_test.go).
//
// Needs DATABASE_URL (CI's Test job provides one); skipped otherwise.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// recordingMailer records who got a set-password mail.
type recordingMailer struct {
	deliverable bool
	mu          sync.Mutex
	to          []string
}

func (m *recordingMailer) CanDeliverTo(context.Context, string) bool { return m.deliverable }
func (m *recordingMailer) SendAccountSetupEmail(_ context.Context, _, to, _, _, _ string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.to = append(m.to, to)
	return nil
}

// recordingRoster records the notices to the other platform administrators.
type recordingRoster struct {
	mu    sync.Mutex
	kinds []string
	texts []string
}

func (r *recordingRoster) NotifyRosterChange(_ context.Context, _ *admin.AdminUser, kind, summary string, _ adminconsole.ClientInfo) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kinds = append(r.kinds, kind)
	r.texts = append(r.texts, summary)
}

func TestAdminChangePendingOwnerEmail_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer raw.Close()
	if err := raw.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	ctx := context.Background()
	pg := &postgres.DB{DB: raw}
	log := logger.NewNop()
	tenantRepo := postgres.NewTenantRepository(pg)
	userRepo := postgres.NewUserRepository(pg)
	tenants := tenant.NewTenantService(tenantRepo, log)
	auditSvc := auditapp.NewAuditService(postgres.NewAuditRepository(pg), log)
	authSvc := auth.NewAuthService(userRepo, postgres.NewSessionRepository(raw), postgres.NewRefreshTokenRepository(raw), tenantRepo, auditSvc,
		config.AuthConfig{JWTSecret: "owner-email-change-test-secret-0123456789abcdef", JWTIssuer: "test",
			AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour, SessionDuration: time.Hour}, log)

	const base = "https://app.example.test"
	roster := &recordingRoster{}
	newHandler := func(mailer *recordingMailer) *AdminOrganizationHandler {
		prov := tenant.NewUserProvisioningService(tenantRepo, userRepo, nil, mailer, auditSvc, log)
		return NewAdminOrganizationHandler(postgres.NewAdminOrganizationRepository(pg), tenants, userRepo, validator.New(), log).
			WithUserProvisioning(prov).WithStepUp(recoveryStepUp{}).WithRosterNotifier(roster).
			WithEmailDelivery(func() bool { return mailer.deliverable }).WithAppBaseURL(base)
	}
	addr := func() string {
		a := "adm-oe-" + uuid.NewString()[:8] + "@it.test"
		t.Cleanup(func() { _, _ = raw.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, a) })
		return a
	}
	org := func() string {
		id := uuid.NewString()
		if _, err := raw.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'Owner email IT', $2)`,
			id, "adm-oe-"+strings.ReplaceAll(id[:13], "-", "")); err != nil {
			t.Fatalf("seed org: %v", err)
		}
		t.Cleanup(func() {
			_, _ = raw.ExecContext(ctx, `DELETE FROM users WHERE id IN (SELECT user_id FROM tenant_members WHERE tenant_id = $1)`, id)
			for _, q := range []string{`DELETE FROM tenant_invitations WHERE tenant_id = $1`, `DELETE FROM audit_log_chain WHERE tenant_id = $1`,
				`DELETE FROM audit_logs WHERE tenant_id = $1`, `DELETE FROM user_roles WHERE tenant_id = $1`,
				`DELETE FROM tenant_members WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
				_, _ = raw.ExecContext(ctx, q, id)
			}
		})
		return id
	}
	withAdmin := func(req *http.Request) *http.Request {
		a, err := admin.NewAdminUser("oe-ops@op.example", "OE", admin.AdminRoleOpsAdmin, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := context.WithValue(req.Context(), middleware.AdminRoleKey, string(admin.AdminRoleOpsAdmin))
		return req.WithContext(context.WithValue(c, middleware.AdminUserKey, a))
	}
	// firstOwner creates the organization's first owner (email off) at the
	// given address and returns the account id and the link shown at creation.
	firstOwner := func(orgID, email string) (string, string) {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/admin/tenants/"+orgID+"/users",
			strings.NewReader(`{"email":"`+email+`","name":"Owner"}`))
		req.SetPathValue(middleware.AdminTenantParam, orgID)
		rec := httptest.NewRecorder()
		newHandler(&recordingMailer{}).CreateUser(rec, withAdmin(req))
		var out ProvisionedUserResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusCreated || out.SetupToken == "" {
			t.Fatalf("first owner: %d %s", rec.Code, rec.Body.String())
		}
		return out.User.ID, out.SetupToken
	}
	call := func(h *AdminOrganizationHandler, userID, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/admin/platform-users/"+userID+"/owner-email", strings.NewReader(body))
		req.SetPathValue("user_id", userID)
		rec := httptest.NewRecorder()
		h.ChangePendingOwnerEmail(rec, withAdmin(req))
		return rec
	}
	body := func(orgID, email string) string {
		return `{"organization_id":"` + orgID + `","new_email":"` + email + `","reason":"Wrong owner address typed; ticket 88"}`
	}
	setPassword := func(token string) error {
		return authSvc.ResetPassword(ctx, auth.ResetPasswordInput{Token: token, NewPassword: "Correct-Horse-Battery-9"})
	}
	emailOf := func(userID string) string {
		var e string
		if err := raw.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&e); err != nil {
			t.Fatal(err)
		}
		return e
	}

	// addMember puts another person in the organization; used says that they
	// set a password.
	addMember := func(orgID, status string, used bool) {
		t.Helper()
		uid := uuid.NewString()
		var hash any
		if used {
			hash = "x"
		}
		if _, err := raw.ExecContext(context.Background(), `INSERT INTO users (id, email, name, status, auth_provider, password_hash) VALUES ($1, $2, 'M', 'active', 'local', $3)`,
			uid, uid+"@it.test", hash); err != nil {
			t.Fatalf("seed member: %v", err)
		}
		if _, err := raw.ExecContext(context.Background(), `INSERT INTO tenant_members (id, tenant_id, user_id, role, status) VALUES ($1, $2, $3, 'member', $4)`,
			uuid.NewString(), orgID, uid, status); err != nil {
			t.Fatalf("seed membership: %v", err)
		}
	}

	t.Run("an organization other people have used: 409, nothing changed", func(t *testing.T) {
		for _, status := range []string{"active", "suspended"} {
			id, oldAddr := org(), addr()
			userID, first := firstOwner(id, oldAddr)
			addMember(id, status, true)
			for name, h := range map[string]*AdminOrganizationHandler{"email off": newHandler(&recordingMailer{}), "email on": newHandler(&recordingMailer{deliverable: true})} {
				rec := call(h, userID, body(id, addr()))
				if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ORGANIZATION_IN_USE") {
					t.Errorf("%s member, %s: status %d (%s), want 409 ORGANIZATION_IN_USE", status, name, rec.Code, rec.Body.String())
				}
			}
			if got := emailOf(userID); got != oldAddr {
				t.Errorf("%s member: email changed to %q", status, got)
			}
			if err := setPassword(first); err != nil {
				t.Errorf("%s member: a refused call revoked the link: %v", status, err)
			}
		}
	})

	t.Run("a member who never came does not stop the correction", func(t *testing.T) {
		id := org()
		userID, _ := firstOwner(id, addr())
		addMember(id, "active", false)
		if rec := call(newHandler(&recordingMailer{}), userID, body(id, addr())); rec.Code != http.StatusOK {
			t.Fatalf("status %d (%s), want 200", rec.Code, rec.Body.String())
		}
	})

	t.Run("email off: new address, new link once, every earlier link and invitation revoked", func(t *testing.T) {
		id, oldAddr, newAddr := org(), addr(), addr()
		userID, first := firstOwner(id, oldAddr)
		inv, err := tenantdom.NewInvitation(shared.MustIDFromString(id), oldAddr, tenantdom.RoleMember, shared.MustIDFromString(userID), []string{"00000000-0000-0000-0000-000000000003"})
		if err != nil {
			t.Fatal(err)
		}
		if err := tenantRepo.CreateInvitation(ctx, inv); err != nil {
			t.Fatalf("seed invitation: %v", err)
		}
		other := addr()
		otherInv, _ := tenantdom.NewInvitation(shared.MustIDFromString(id), other, tenantdom.RoleMember, shared.MustIDFromString(userID), []string{"00000000-0000-0000-0000-000000000003"})
		if err := tenantRepo.CreateInvitation(ctx, otherInv); err != nil {
			t.Fatalf("seed other invitation: %v", err)
		}

		rec := call(newHandler(&recordingMailer{}), userID, body(id, strings.ToUpper(newAddr[:3])+newAddr[3:]))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d (%s)", rec.Code, rec.Body.String())
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control %q, want no-store", cc)
		}
		var out ProvisionedUserResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.SetupToken == "" || out.SetupToken == first || out.EmailSent || out.SetupURL != base+"/set-password#token="+out.SetupToken+"&email="+url.QueryEscape(out.User.Email) {
			t.Fatalf("answer %+v: want a new token, not emailed", out)
		}
		if got := emailOf(userID); got != newAddr {
			t.Fatalf("email = %q, want %q (lower case)", got, newAddr)
		}
		if _, err := userRepo.GetByEmail(ctx, oldAddr); !shared.IsNotFound(err) {
			t.Fatalf("the old address still has an account: %v", err)
		}
		if _, err := tenantRepo.GetPendingInvitationByEmail(ctx, shared.MustIDFromString(id), oldAddr); !shared.IsNotFound(err) {
			t.Fatalf("the invitation to the old address survived: %v", err)
		}
		if _, err := tenantRepo.GetPendingInvitationByEmail(ctx, shared.MustIDFromString(id), other); err != nil {
			t.Fatalf("another address's invitation was touched: %v", err)
		}
		if err := setPassword(first); !errors.Is(err, auth.ErrInvalidResetToken) {
			t.Fatalf("the link for the old address still works: err = %v", err)
		}
		if err := setPassword(out.SetupToken); err != nil {
			t.Fatalf("new link: %v", err)
		}
		if err := setPassword(out.SetupToken); !errors.Is(err, auth.ErrInvalidResetToken) {
			t.Fatalf("the new link worked twice: err = %v", err)
		}
		// Used now: not pending, no further change.
		if rec := call(newHandler(&recordingMailer{}), userID, body(id, addr())); rec.Code != http.StatusConflict {
			t.Fatalf("account in use: status %d, want 409", rec.Code)
		}
	})

	t.Run("email on: the link is mailed to the new address only and never returned", func(t *testing.T) {
		id, oldAddr, newAddr := org(), addr(), addr()
		userID, first := firstOwner(id, oldAddr)
		mailer := &recordingMailer{deliverable: true}
		rec := call(newHandler(mailer), userID, body(id, newAddr))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d (%s)", rec.Code, rec.Body.String())
		}
		var out ProvisionedUserResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out.SetupToken != "" || !out.EmailSent || strings.Contains(rec.Body.String(), "set-password#token") {
			t.Fatalf("answer %s: want mailed, no link", rec.Body.String())
		}
		if len(mailer.to) != 1 || mailer.to[0] != newAddr {
			t.Fatalf("mailed to %v, want only %s", mailer.to, newAddr)
		}
		if err := setPassword(first); !errors.Is(err, auth.ErrInvalidResetToken) {
			t.Fatalf("the old link still works: err = %v", err)
		}
	})

	t.Run("the new address already has an account: 409, nothing changed", func(t *testing.T) {
		id, taken := org(), addr()
		oldAddr := addr()
		userID, first := firstOwner(id, oldAddr)
		_, _ = firstOwner(org(), taken)
		rec := call(newHandler(&recordingMailer{}), userID, body(id, taken))
		if rec.Code != http.StatusConflict {
			t.Fatalf("status %d (%s), want 409", rec.Code, rec.Body.String())
		}
		if got := emailOf(userID); got != oldAddr {
			t.Fatalf("email changed to %q", got)
		}
		if err := setPassword(first); err != nil {
			t.Fatalf("the refused call revoked the existing link: %v", err)
		}
	})

	t.Run("not pending: an account that signed in or has a password is refused", func(t *testing.T) {
		id := org()
		userID, first := firstOwner(id, addr())
		if err := setPassword(first); err != nil {
			t.Fatal(err)
		}
		rec := call(newHandler(&recordingMailer{}), userID, body(id, addr()))
		if rec.Code != http.StatusConflict {
			t.Fatalf("status %d (%s), want 409", rec.Code, rec.Body.String())
		}
	})

	t.Run("an account that signed in without a password is refused", func(t *testing.T) {
		id := org()
		userID, _ := firstOwner(id, addr())
		if _, err := raw.ExecContext(ctx, `UPDATE users SET last_login_at = now() WHERE id = $1`, userID); err != nil {
			t.Fatal(err)
		}
		if rec := call(newHandler(&recordingMailer{}), userID, body(id, addr())); rec.Code != http.StatusConflict {
			t.Fatalf("status %d, want 409", rec.Code)
		}
	})

	t.Run("another organization's owner: 404, nothing changed", func(t *testing.T) {
		mine, other := org(), org()
		oldAddr := addr()
		userID, first := firstOwner(other, oldAddr)
		if rec := call(newHandler(&recordingMailer{}), userID, body(mine, addr())); rec.Code != http.StatusNotFound {
			t.Fatalf("status %d (%s), want 404", rec.Code, rec.Body.String())
		}
		if got := emailOf(userID); got != oldAddr {
			t.Fatalf("email changed to %q", got)
		}
		if err := setPassword(first); err != nil {
			t.Fatalf("a refused call changed the other organization's link: %v", err)
		}
	})

	t.Run("not an owner of the organization: 409, a member is never changed", func(t *testing.T) {
		id := org()
		_, _ = firstOwner(id, addr())
		memberAddr := addr()
		memberID := uuid.NewString()
		if _, err := raw.ExecContext(ctx, `INSERT INTO users (id, email, name, status, auth_provider) VALUES ($1, $2, 'M', 'active', 'local')`, memberID, memberAddr); err != nil {
			t.Fatalf("seed member: %v", err)
		}
		if _, err := raw.ExecContext(ctx, `INSERT INTO tenant_members (id, tenant_id, user_id, role) VALUES ($1, $2, $3, 'member')`, uuid.NewString(), id, memberID); err != nil {
			t.Fatalf("seed membership: %v", err)
		}
		if rec := call(newHandler(&recordingMailer{}), memberID, body(id, addr())); rec.Code != http.StatusConflict {
			t.Fatalf("status %d (%s), want 409", rec.Code, rec.Body.String())
		}
		if got := emailOf(memberID); got != memberAddr {
			t.Fatalf("member email changed to %q", got)
		}
	})

	t.Run("an account in another organization too: 409", func(t *testing.T) {
		id, second := org(), org()
		userID, _ := firstOwner(id, addr())
		if _, err := raw.ExecContext(ctx, `INSERT INTO tenant_members (id, tenant_id, user_id, role) VALUES ($1, $2, $3, 'member')`, uuid.NewString(), second, userID); err != nil {
			t.Fatalf("second membership: %v", err)
		}
		if rec := call(newHandler(&recordingMailer{}), userID, body(id, addr())); rec.Code != http.StatusConflict {
			t.Fatalf("status %d, want 409", rec.Code)
		}
	})

	t.Run("bad requests: same address, bad address, no reason, bad ids", func(t *testing.T) {
		id, oldAddr := org(), addr()
		userID, _ := firstOwner(id, oldAddr)
		h := newHandler(&recordingMailer{})
		for name, b := range map[string]string{
			"same address": body(id, strings.ToUpper(oldAddr)),
			"bad address":  body(id, "not-an-address"),
			"no address":   `{"organization_id":"` + id + `","reason":"Wrong owner address typed; ticket 88"}`,
			"no reason":    `{"organization_id":"` + id + `","new_email":"` + addr() + `"}`,
			"short reason": `{"organization_id":"` + id + `","new_email":"` + addr() + `","reason":"typo"}`,
			"bad org id":   `{"organization_id":"x","new_email":"` + addr() + `","reason":"Wrong owner address typed; ticket 88"}`,
		} {
			if rec := call(h, userID, b); rec.Code != http.StatusBadRequest {
				t.Errorf("%s: status %d (%s), want 400", name, rec.Code, rec.Body.String())
			}
		}
		if got := emailOf(userID); got != oldAddr {
			t.Fatalf("email changed to %q", got)
		}
	})

	t.Run("audit: both addresses masked, never the link; other administrators told", func(t *testing.T) {
		id, oldAddr, newAddr := org(), addr(), addr()
		userID, _ := firstOwner(id, oldAddr)
		before := len(roster.kinds)
		rec := call(newHandler(&recordingMailer{}), userID, body(id, newAddr))
		var out ProvisionedUserResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		var n int
		if err := raw.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2
			AND message LIKE 'Owner email changed from ***@it.test to ***@it.test%'`, id, userID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("audit rows = %d, want 1", n)
		}
		for _, secret := range []string{out.SetupToken, oldAddr, newAddr} {
			var leaks int
			if err := raw.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2 AND action = 'user.updated'
				AND (message LIKE '%' || $3 || '%' OR metadata::text LIKE '%' || $3 || '%' OR coalesce(resource_name, '') LIKE '%' || $3 || '%')`,
				id, userID, secret).Scan(&leaks); err != nil {
				t.Fatal(err)
			}
			if leaks != 0 {
				t.Fatalf("%q is in the audit log", secret)
			}
		}
		if len(roster.kinds) != before+1 || roster.kinds[before] != adminconsole.RosterOwnerEmailChanged {
			t.Fatalf("notices %v, want one %s", roster.kinds[before:], adminconsole.RosterOwnerEmailChanged)
		}
		if strings.Contains(roster.texts[before], oldAddr) || strings.Contains(roster.texts[before], newAddr) {
			t.Fatalf("the notice names an address in full: %q", roster.texts[before])
		}
	})
}
