package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/orgdeletion"
	"github.com/openctemio/openctem/server/internal/app/suspension"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/password"
	"github.com/openctemio/openctem/server/pkg/totp"
)

// An owner can always stop the deletion of an organization that waits for it,
// against the real stores and the real access gate: the organization is closed
// to every credential, and still no rule of its own may keep every owner out
// until it is deleted.
func TestCancelOrganizationDeletion_OwnerIsNeverLockedOut_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := sqlDB.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	ctx := context.Background()
	exec := func(t *testing.T, q string, args ...any) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()
	users, tenants := postgres.NewUserRepository(db), postgres.NewTenantRepository(db)
	sessions := postgres.NewSessionRepository(sqlDB)
	audit := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
	cfg := config.AuthConfig{JWTSecret: strings.Repeat("s", 48), JWTIssuer: "test", AccessTokenDuration: time.Minute,
		RefreshTokenDuration: time.Hour, SessionDuration: time.Hour}
	svc := auth.NewAuthService(users, sessions, postgres.NewRefreshTokenRepository(sqlDB), tenants, audit, cfg, log)
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetMFA(postgres.NewUserMFARepository(db), cipher, "OpenCTEM")
	status := postgres.NewOrganizationStatusRepository(db)
	gate := suspension.NewGate(status, nil, log)
	svc.SetOrganizationGate(gate)
	deletions := orgdeletion.NewService(status, nil, gate, nil, audit, log)
	h := NewLocalAuthHandler(svc, nil, nil, cfg, log)
	h.SetOrganizationDeletion(deletions)

	const pw = "Stop-deletion-db-pw-1"
	hash, err := password.New(password.WithCost(4)).Hash(pw)
	if err != nil {
		t.Fatal(err)
	}

	// closed creates an organization with these rules and one owner who has a
	// password and no second factor, and schedules its deletion.
	closed := func(t *testing.T, rules func(*tenantdom.SecuritySettings)) (*userdom.User, shared.ID) {
		t.Helper()
		tag := shared.NewID().String()[24:]
		u, err := userdom.NewLocalUser("stop-"+tag+"@stop.example", "Owner", hash)
		if err != nil {
			t.Fatal(err)
		}
		u.VerifyEmail()
		if err := users.Create(ctx, u); err != nil {
			t.Fatalf("create user: %v", err)
		}
		org, err := tenantdom.NewTenant("Stop deletion", "stop-"+tag, u.ID().String())
		if err != nil {
			t.Fatal(err)
		}
		st := org.TypedSettings()
		st.Security.MFARequired, st.Security.MFARequiredForAdmins, st.Security.SSOEnforced = false, false, false
		rules(&st.Security)
		if err := org.UpdateSettings(st); err != nil {
			t.Fatal(err)
		}
		m, err := tenantdom.NewOwnerMembership(u.ID(), org.ID())
		if err != nil {
			t.Fatal(err)
		}
		if err := tenants.CreateWithOwner(ctx, org, m); err != nil {
			t.Fatalf("create organization: %v", err)
		}
		t.Cleanup(func() {
			for _, q := range []string{`DELETE FROM audit_log_chain WHERE tenant_id = $1`, `DELETE FROM audit_logs WHERE tenant_id = $1`,
				`DELETE FROM user_roles WHERE tenant_id = $1`, `DELETE FROM tenant_members WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
				_, _ = sqlDB.ExecContext(ctx, q, org.ID().String())
			}
			for _, q := range []string{`DELETE FROM user_mfa_recovery_codes WHERE user_id = $1`, `DELETE FROM user_mfa WHERE user_id = $1`,
				`DELETE FROM refresh_tokens WHERE user_id = $1`, `DELETE FROM sessions WHERE user_id = $1`, `DELETE FROM users WHERE id = $1`} {
				_, _ = sqlDB.ExecContext(ctx, q, u.ID().String())
			}
		})
		if _, err := deletions.Schedule(ctx, auditapp.AuditContext{ActorID: u.ID().String()}, org.ID(), u.ID()); err != nil {
			t.Fatalf("schedule: %v", err)
		}
		got, err := tenants.GetMembership(ctx, u.ID(), org.ID())
		if err != nil || got == nil || got.Role() != tenantdom.RoleOwner {
			t.Fatalf("the owner's membership of a closed organization: %+v %v", got, err)
		}
		return u, org.ID()
	}
	signIn := func(t *testing.T, u *userdom.User) *auth.LoginResult {
		t.Helper()
		res, err := svc.Login(ctx, auth.LoginInput{Email: u.Email(), Password: pw, IPAddress: "127.0.0.1", UserAgent: "test"})
		if err != nil {
			t.Fatalf("sign in: %v", err)
		}
		return res
	}
	stop := func(t *testing.T, org shared.ID, refresh string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"tenant_id": org.String(), "refresh_token": refresh})
		rec := httptest.NewRecorder()
		h.CancelOrganizationDeletion(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost,
			"/api/v1/auth/organization-deletion/cancel", strings.NewReader(string(body))))
		return rec.Code, rec.Body.String()
	}
	stopped := func(t *testing.T, org shared.ID, refresh string) {
		t.Helper()
		if code, body := stop(t, org, refresh); code != http.StatusOK {
			t.Fatalf("the owner cannot stop the deletion: %d %s", code, body)
		}
		if err := gate.CheckAccess(ctx, org); err != nil {
			t.Fatalf("the organization is not open again: %v", err)
		}
	}
	ruleNotMet := func(t *testing.T, org shared.ID) string {
		t.Helper()
		var meta string
		if err := sqlDB.QueryRowContext(ctx, `SELECT COALESCE(metadata->>'sign_in_rules_not_met', '') FROM audit_logs
			WHERE tenant_id = $1 AND action = 'tenant.deletion_canceled'`, org.String()).Scan(&meta); err != nil {
			t.Fatalf("audit entry of the cancel: %v", err)
		}
		return meta
	}

	t.Run("no rule: the sign-in lists the organization and the owner stops the deletion", func(t *testing.T) {
		u, org := closed(t, func(*tenantdom.SecuritySettings) {})
		res := signIn(t, u)
		if len(res.SuspendedTenants) != 1 || res.SuspendedTenants[0].TenantID != org.String() ||
			res.SuspendedTenants[0].DeletionDueAt == nil || res.SuspendedTenants[0].Role != "owner" {
			t.Fatalf("the sign-in does not offer the organization: %+v", res.SuspendedTenants)
		}
		stopped(t, org, res.RefreshToken)
		if got := ruleNotMet(t, org); got != "" {
			t.Errorf("audit names a rule that was met: %s", got)
		}
	})

	t.Run("single sign-on enforced, password and no second factor: a fresh sign-in is enough", func(t *testing.T) {
		u, org := closed(t, func(s *tenantdom.SecuritySettings) { s.SSOEnforced = true })
		res := signIn(t, u)
		// An old session is not: the person signs in again first.
		exec(t, `UPDATE sessions SET created_at = now() - interval '11 minutes' WHERE user_id = $1`, u.ID().String())
		if code, body := stop(t, org, res.RefreshToken); code != http.StatusForbidden || !strings.Contains(body, "REAUTH_REQUIRED") {
			t.Fatalf("an old session: %d %s, want 403 REAUTH_REQUIRED", code, body)
		}
		stopped(t, org, signIn(t, u).RefreshToken)
		if got := ruleNotMet(t, org); !strings.Contains(got, "SSO_REQUIRED") {
			t.Errorf("audit names %q, want SSO_REQUIRED", got)
		}
	})

	t.Run("single sign-on enforced, signed in through the organization's provider", func(t *testing.T) {
		u, org := closed(t, func(s *tenantdom.SecuritySettings) { s.SSOEnforced = true })
		res := signIn(t, u)
		exec(t, `UPDATE sessions SET auth_method = $2, idp_tenant_id = $3 WHERE user_id = $1`,
			u.ID().String(), string(sessiondom.AuthMethodSSO), org.String())
		stopped(t, org, res.RefreshToken)
		if got := ruleNotMet(t, org); got != "" {
			t.Errorf("audit names a rule that was met: %s", got)
		}
	})

	t.Run("two-factor required and not set up: the sign-in sets it up although the organization is closed", func(t *testing.T) {
		u, org := closed(t, func(s *tenantdom.SecuritySettings) { s.MFARequired = true })
		res := signIn(t, u)
		if res.MFAChallenge == nil || res.RefreshToken != "" {
			t.Fatalf("the sign-in must lead to the set-up of the second factor: %+v", res)
		}
		setup, err := svc.BeginMFAEnrollmentFromChallenge(ctx, res.MFAChallenge.Token, "")
		if err != nil {
			t.Fatalf("set-up: %v", err)
		}
		code, err := totp.Code(setup.Secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		done, _, err := svc.CompleteMFAEnrollmentFromChallenge(ctx, auth.CompleteMFAEnrollmentInput{
			Token: res.MFAChallenge.Token, Code: code, IPAddress: "127.0.0.1", UserAgent: "test"})
		if err != nil {
			t.Fatalf("confirm: %v", err)
		}
		stopped(t, org, done.RefreshToken)
	})

	t.Run("a session from before the two-factor rule is still refused", func(t *testing.T) {
		u, org := closed(t, func(*tenantdom.SecuritySettings) {})
		res := signIn(t, u)
		exec(t, `UPDATE tenants SET settings = jsonb_set(settings, '{security,mfa_required}', 'true') WHERE id = $1`, org.String())
		if code, body := stop(t, org, res.RefreshToken); code != http.StatusForbidden || !strings.Contains(body, "MFA_ENROLLMENT_REQUIRED") {
			t.Fatalf("%d %s, want 403 MFA_ENROLLMENT_REQUIRED", code, body)
		}
	})

	t.Run("the account's own list tells an owner only, and only while it waits", func(t *testing.T) {
		own := NewUserHandler(nil, tenantapp.NewTenantService(tenants, log), nil, log)
		told := func(u *userdom.User, org shared.ID) bool {
			t.Helper()
			rows, err := own.MyTenantsResponse(ctx, u.ID())
			if err != nil || len(rows) != 1 || rows[0].ID != org.String() {
				t.Fatalf("own organizations: %+v %v", rows, err)
			}
			raw, _ := json.Marshal(rows[0])
			return strings.Contains(string(raw), `"deletion_due_at"`)
		}
		u, org := closed(t, func(*tenantdom.SecuritySettings) {})
		if !told(u, org) {
			t.Fatal("the owner is not told that the organization waits for its deletion")
		}
		stopped(t, org, signIn(t, u).RefreshToken)
		if told(u, org) {
			t.Fatal("a canceled deletion is still listed")
		}
		member, theirs := closed(t, func(*tenantdom.SecuritySettings) {})
		exec(t, `UPDATE tenant_members SET role = 'member' WHERE user_id = $1 AND tenant_id = $2`, member.ID().String(), theirs.String())
		exec(t, `DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, member.ID().String(), theirs.String())
		if told(member, theirs) {
			t.Fatal("a member who cannot cancel is given the deletion date")
		}
	})

	t.Run("a member who is not an owner never stops it, whatever the rules", func(t *testing.T) {
		u, org := closed(t, func(s *tenantdom.SecuritySettings) { s.SSOEnforced = true })
		exec(t, `UPDATE tenant_members SET role = 'member' WHERE user_id = $1 AND tenant_id = $2`, u.ID().String(), org.String())
		exec(t, `DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, u.ID().String(), org.String())
		if code, body := stop(t, org, signIn(t, u).RefreshToken); code != http.StatusForbidden || !strings.Contains(body, "Only an owner") {
			t.Fatalf("%d %s, want 403 for a non-owner", code, body)
		}
	})
}
