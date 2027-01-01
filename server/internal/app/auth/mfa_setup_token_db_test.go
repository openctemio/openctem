package auth

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/password"
	"github.com/openctemio/openctem/server/pkg/totp"
)

// Starting an authenticator setup again, against the real stores: the browser
// that was shown the secret sees the same one, nobody else does
// (docs/specs/authenticator-setup-keeps-its-code.md).
func TestAuthenticatorSetupKeepsItsCode_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	ctx := context.Background()
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer sqlDB.Close()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	db := &postgres.DB{DB: sqlDB}

	users := postgres.NewUserRepository(db)
	tenants := postgres.NewTenantRepository(db)
	mfaRepo := postgres.NewUserMFARepository(db)
	cfg := config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
		RefreshTokenDuration: time.Hour, SessionDuration: time.Hour, MaxLoginAttempts: 5, LockoutDuration: 15 * time.Minute}
	svc := NewAuthService(users, postgres.NewSessionRepository(sqlDB), postgres.NewRefreshTokenRepository(sqlDB), tenants,
		auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop()), cfg, logger.NewNop())
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetMFA(mfaRepo, cipher, "OpenCTEM")
	svc.passwordHasher = password.New(password.WithCost(4))

	const pw = "Setup-keeps-db-pw-1"
	hash, err := svc.passwordHasher.Hash(pw)
	if err != nil {
		t.Fatal(err)
	}
	newAccount := func(t *testing.T) *userdom.User {
		t.Helper()
		u, err := userdom.NewLocalUser("ask-"+shared.NewID().String()+"@example.com", "P", hash)
		if err != nil {
			t.Fatal(err)
		}
		u.VerifyEmail()
		if err := users.Create(ctx, u); err != nil {
			t.Fatalf("create user: %v", err)
		}
		t.Cleanup(func() { _, _ = sqlDB.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, u.ID().String()) })
		return u
	}
	// newMember belongs to an organization that requires two-factor.
	newMember := func(t *testing.T) *userdom.User {
		t.Helper()
		u := newAccount(t)
		tn, err := tenantdom.NewTenant("Strict Org", "ask-"+shared.NewID().String()[24:], u.ID().String())
		if err != nil {
			t.Fatal(err)
		}
		st := tn.TypedSettings()
		st.Security.MFARequired = true
		if err := tn.UpdateSettings(st); err != nil {
			t.Fatal(err)
		}
		if err := tenants.Create(ctx, tn); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
		ms, err := tenantdom.NewMembership(u.ID(), tn.ID(), tenantdom.Role("member"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tenants.CreateMembership(ctx, ms); err != nil {
			t.Fatalf("create membership: %v", err)
		}
		t.Cleanup(func() {
			_, _ = sqlDB.ExecContext(ctx, `DELETE FROM tenant_members WHERE tenant_id = $1`, tn.ID().String())
			_, _ = sqlDB.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tn.ID().String())
		})
		return u
	}
	challenge := func(t *testing.T, u *userdom.User) string {
		t.Helper()
		res, err := svc.Login(ctx, LoginInput{Email: u.Email(), Password: pw})
		if err != nil {
			t.Fatalf("login: %v", err)
		}
		if res.MFAChallenge == nil || res.MFAChallenge.Purpose != mfa.PurposeEnroll {
			t.Fatalf("login gave no enrollment step: %+v", res.MFAChallenge)
		}
		return res.MFAChallenge.Token
	}
	enrollStart := func(t *testing.T, challengeToken, setupToken string) *MFASetup {
		t.Helper()
		s, err := svc.BeginMFAEnrollmentFromChallenge(ctx, challengeToken, setupToken)
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		return s
	}
	accountStart := func(t *testing.T, u *userdom.User, setupToken string) *MFASetup {
		t.Helper()
		s, err := svc.BeginMFASetup(ctx, u.ID().String(), setupToken)
		if err != nil {
			t.Fatalf("setup: %v", err)
		}
		return s
	}
	code := func(t *testing.T, secret string) string {
		t.Helper()
		c, err := totp.Code(secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	age := func(t *testing.T, u *userdom.User, by time.Duration) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, `UPDATE user_mfa SET pending_created_at = NOW() - make_interval(secs => $2) WHERE user_id = $1`,
			u.ID().String(), by.Seconds()); err != nil {
			t.Fatal(err)
		}
	}
	enable := func(t *testing.T, u *userdom.User, secret string) []string {
		t.Helper()
		codes, err := svc.EnableMFA(ctx, auditapp.AuditContext{}, u.ID().String(), pw, code(t, secret))
		if err != nil {
			t.Fatalf("enable: %v", err)
		}
		if _, err := sqlDB.ExecContext(ctx, `UPDATE user_mfa SET last_used_step = 0 WHERE user_id = $1`, u.ID().String()); err != nil {
			t.Fatal(err)
		}
		return codes
	}

	t.Run("a password alone makes no browser known", func(t *testing.T) {
		res, err := svc.Login(ctx, LoginInput{Email: newMember(t).Email(), Password: pw, IPAddress: "203.0.113.7"})
		if err != nil || res.MFAChallenge == nil {
			t.Fatalf("login: %+v, %v", res, err)
		}
		if res.DeviceToken != "" {
			t.Fatal("a browser was remembered before the second step")
		}
		res, err = svc.Login(ctx, LoginInput{Email: newAccount(t).Email(), Password: pw, IPAddress: "203.0.113.7"})
		if err != nil || res.DeviceToken == "" {
			t.Fatalf("a completed sign-in must remember the browser: %+v, %v", res, err)
		}
	})

	t.Run("a page load and a new sign-in show the same secret, and its code turns 2FA on", func(t *testing.T) {
		u := newMember(t)
		first := challenge(t, u)
		a := enrollStart(t, first, "")
		if b := enrollStart(t, first, a.SetupToken); b.Secret != a.Secret || b.OTPAuthURI != a.OTPAuthURI || b.SetupToken != a.SetupToken {
			t.Fatal("a page load changed the secret")
		}
		second := challenge(t, u)
		if b := enrollStart(t, second, a.SetupToken); b.Secret != a.Secret {
			t.Fatal("signing in again changed the secret")
		}
		if _, codes, err := svc.CompleteMFAEnrollmentFromChallenge(ctx, CompleteMFAEnrollmentInput{Token: second, Code: code(t, a.Secret)}); err != nil || len(codes) == 0 {
			t.Fatalf("the first QR code's entry is refused: %v", err)
		}
	})

	t.Run("somebody else with the password gets another secret", func(t *testing.T) {
		u := newMember(t)
		person := enrollStart(t, challenge(t, u), "")
		attacker := enrollStart(t, challenge(t, u), "")
		if attacker.Secret == person.Secret {
			t.Fatal("the password alone shows the secret the person is about to confirm")
		}
		c := challenge(t, u)
		if _, _, err := svc.CompleteMFAEnrollmentFromChallenge(ctx, CompleteMFAEnrollmentInput{Token: c, Code: code(t, person.Secret)}); !errors.Is(err, ErrMFACodeInvalid) {
			t.Fatalf("code of the replaced secret: %v, want ErrMFACodeInvalid", err)
		}
		// The attacker started last. The person starts again and, with a token
		// that is not the pending secret's, is not shown the attacker's.
		if again := enrollStart(t, challenge(t, u), person.SetupToken); again.Secret == attacker.Secret || again.Secret == person.Secret {
			t.Fatal("an old token was answered with a stored secret")
		}
	})

	t.Run("a wrong token, or another account's, gives a new secret", func(t *testing.T) {
		u, other := newAccount(t), newAccount(t)
		a, foreign := accountStart(t, u, ""), accountStart(t, other, "")
		for name, tok := range map[string]string{
			"invented": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "of another account": foreign.SetupToken, "the secret": a.Secret,
		} {
			before := accountStart(t, u, "")
			if got := accountStart(t, u, tok); got.Secret == before.Secret || got.Secret == foreign.Secret {
				t.Fatalf("token %s was shown a stored secret", name)
			}
		}
	})

	t.Run("shown again for 15 minutes, each time from the start", func(t *testing.T) {
		u := newAccount(t)
		a := accountStart(t, u, "")
		age(t, u, 14*time.Minute)
		if b := accountStart(t, u, a.SetupToken); b.Secret != a.Secret {
			t.Fatal("a new secret after 14 minutes")
		}
		f, err := mfaRepo.GetFactor(ctx, u.ID())
		if err != nil || !f.PendingWithin(time.Minute, time.Now()) {
			t.Fatalf("showing it again did not restart its time: %+v %v", f, err)
		}
		age(t, u, 16*time.Minute)
		if b := accountStart(t, u, a.SetupToken); b.Secret == a.Secret {
			t.Fatal("the same secret after 16 minutes")
		}
	})

	t.Run("a first setup can be confirmed for an hour", func(t *testing.T) {
		u := newAccount(t)
		a := accountStart(t, u, "")
		age(t, u, 61*time.Minute)
		if _, err := svc.EnableMFA(ctx, auditapp.AuditContext{}, u.ID().String(), pw, code(t, a.Secret)); !errors.Is(err, ErrMFANoPendingSetup) {
			t.Fatalf("after 61 minutes: %v, want ErrMFANoPendingSetup", err)
		}
		age(t, u, 59*time.Minute)
		enable(t, u, a.Secret)
	})

	t.Run("once it is on, the secret is never shown again", func(t *testing.T) {
		u := newMember(t)
		stale, used := challenge(t, u), challenge(t, u)
		a := enrollStart(t, used, "")
		if _, _, err := svc.CompleteMFAEnrollmentFromChallenge(ctx, CompleteMFAEnrollmentInput{Token: used, Code: code(t, a.Secret)}); err != nil {
			t.Fatal(err)
		}
		f, err := mfaRepo.GetFactor(ctx, u.ID())
		if err != nil || f.PendingSecretEncrypted != "" || f.PendingCreatedAt != nil {
			t.Fatalf("pending secret left behind: %v", err)
		}
		if s, err := svc.BeginMFAEnrollmentFromChallenge(ctx, stale, a.SetupToken); !errors.Is(err, ErrMFAChallengeInvalid) || s != nil {
			t.Fatalf("an older sign-in step: %v, want ErrMFAChallengeInvalid", err)
		}
		if s, err := svc.BeginMFASetup(ctx, u.ID().String(), a.SetupToken); !errors.Is(err, ErrMFAAlreadyEnabled) || s != nil {
			t.Fatalf("the account page: %v, want ErrMFAAlreadyEnabled", err)
		}
		if f, _ := mfaRepo.GetFactor(ctx, u.ID()); f.PendingSecretEncrypted != "" {
			t.Fatal("a refused start left a pending secret")
		}
	})

	t.Run("replacement: the same new secret in the same browser, never the active one", func(t *testing.T) {
		u := newAccount(t)
		active := accountStart(t, u, "")
		recovery := enable(t, u, active.Secret)
		start := func(rc, tok string) *MFASetup {
			t.Helper()
			s, err := svc.BeginMFAReplacement(ctx, u.ID().String(), pw, rc, tok)
			if err != nil {
				t.Fatalf("replacement: %v", err)
			}
			return s
		}
		// The token of the active secret, still in the browser, proves nothing.
		n := start(recovery[0], active.SetupToken)
		if n.Secret == active.Secret {
			t.Fatal("the active secret was shown again")
		}
		if again := start(recovery[1], n.SetupToken); again.Secret != n.Secret {
			t.Fatal("starting again changed the new secret")
		}
		if elsewhere := start(recovery[2], ""); elsewhere.Secret == n.Secret {
			t.Fatal("another browser was shown the new secret")
		}
		// The token replaces neither the password nor the code.
		if _, err := svc.BeginMFAReplacement(ctx, u.ID().String(), "wrong", recovery[3], n.SetupToken); !errors.Is(err, ErrPasswordMismatch) {
			t.Fatalf("wrong password: %v", err)
		}
	})

	t.Run("a start still counts against the sign-in step", func(t *testing.T) {
		u := newMember(t)
		c := challenge(t, u)
		tok := ""
		for range mfa.MaxChallengeAttempts {
			tok = enrollStart(t, c, tok).SetupToken
		}
		if _, err := svc.BeginMFAEnrollmentFromChallenge(ctx, c, tok); !errors.Is(err, ErrMFAChallengeInvalid) {
			t.Fatalf("start %d: %v, want ErrMFAChallengeInvalid", mfa.MaxChallengeAttempts+1, err)
		}
	})

	t.Run("a start that lost a race never brings a secret back", func(t *testing.T) {
		u := newAccount(t)
		a := accountStart(t, u, "")
		seen, err := mfaRepo.GetFactor(ctx, u.ID())
		if err != nil {
			t.Fatal(err)
		}
		// Between reading the factor and renewing it, 2FA is turned on.
		enable(t, u, a.Secret)
		if ok, err := mfaRepo.RenewPendingSecret(ctx, u.ID(), seen.PendingSecretEncrypted); err != nil || ok {
			t.Fatalf("renewed an active secret: %v %v", ok, err)
		}
		if s, err := svc.beginSetup(ctx, u, seen, a.SetupToken); !errors.Is(err, ErrMFAAlreadyEnabled) || s != nil {
			t.Fatalf("a late start over an active authenticator: %v", err)
		}
		if after, err := mfaRepo.GetFactor(ctx, u.ID()); err != nil || after.PendingSecretEncrypted != "" {
			t.Fatalf("a late start wrote a pending secret: %v", err)
		}

		// Many page loads of one browser at once agree on one secret.
		v := newAccount(t)
		first := accountStart(t, v, "")
		var wg sync.WaitGroup
		got := make([]string, 20)
		for i := range got {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if s, err := svc.BeginMFASetup(ctx, v.ID().String(), first.SetupToken); err == nil {
					got[i] = s.Secret
				}
			}()
		}
		wg.Wait()
		for i, s := range got {
			if s != first.Secret {
				t.Fatalf("page load %d got another secret", i)
			}
		}
	})
}
