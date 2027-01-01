package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/password"
	"github.com/openctemio/openctem/server/pkg/totp"
)

type fakeSetupMail struct {
	off   bool
	fail  bool
	codes []string
	to    []string
	// issued is who was told that a setup code was issued.
	issued []string
}

func (f *fakeSetupMail) CanDeliverTo(context.Context, string) bool { return !f.off }

func (f *fakeSetupMail) SendSetupCodeIssuedEmail(_ context.Context, email, _, _ string) error {
	f.issued = append(f.issued, email)
	return nil
}

func (f *fakeSetupMail) SendSetupCodeEmail(_ context.Context, email, _, _, code string) error {
	if f.fail {
		return errors.New("smtp: refused")
	}
	f.to = append(f.to, email)
	f.codes = append(f.codes, code)
	return nil
}

type companyFixture struct {
	t       *testing.T
	ctx     context.Context
	sqlDB   *sql.DB
	db      *postgres.DB
	svc     *AuthService
	users   userdom.Repository
	tenants tenantdom.Repository
	mail    *fakeSetupMail
}

func newCompanyFixture(t *testing.T) *companyFixture {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := sqlDB.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	db := &postgres.DB{DB: sqlDB}
	users := postgres.NewUserRepository(db)
	tenants := postgres.NewTenantRepository(db)
	cfg := config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
		RefreshTokenDuration: time.Hour, SessionDuration: time.Hour}
	svc := NewAuthService(users, postgres.NewSessionRepository(sqlDB), postgres.NewRefreshTokenRepository(sqlDB),
		tenants, auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop()), cfg, logger.NewNop())
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetMFA(postgres.NewUserMFARepository(db), cipher, "OpenCTEM")
	svc.passwordHasher = password.New(password.WithCost(4))
	mail := &fakeSetupMail{}
	svc.SetSetupCodeMailer(mail)
	svc.SetIdentityStore(postgres.NewUserIdentityRepository(db))
	return &companyFixture{t: t, ctx: context.Background(), sqlDB: sqlDB, db: db, svc: svc, users: users, tenants: tenants, mail: mail}
}

func (f *companyFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.sqlDB.ExecContext(f.ctx, q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func (f *companyFixture) count(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.sqlDB.QueryRowContext(f.ctx, q, args...).Scan(&n); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	return n
}

// companyUser is an account that signs in only through a company's provider.
func (f *companyFixture) companyUser() *userdom.User {
	f.t.Helper()
	u, err := userdom.NewFederatedUser("owner-"+uniqueSuffix()+"@example.test", "Owner", "", userdom.AuthProviderMicrosoft)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.users.Create(f.ctx, u); err != nil {
		f.t.Fatal(err)
	}
	ident, err := useridentity.New(u.ID(), useridentity.Key{Issuer: "https://login.example.test/dir", Subject: uniqueSuffix()})
	if err != nil {
		f.t.Fatal(err)
	}
	ident.Source = useridentity.SourceSSO
	if err := postgres.NewUserIdentityRepository(f.db).Create(f.ctx, ident); err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *companyFixture) org(u *userdom.User, role tenantdom.Role, requireMFA bool) *tenantdom.Tenant {
	f.t.Helper()
	sfx := uniqueSuffix()
	tn, err := tenantdom.NewTenant("Company "+sfx[:8], "c-"+sfx, u.ID().String())
	if err != nil {
		f.t.Fatal(err)
	}
	if requireMFA {
		st := tn.TypedSettings()
		st.Security.MFARequired = true
		if err := tn.UpdateSettings(st); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := f.tenants.Create(f.ctx, tn); err != nil {
		f.t.Fatal(err)
	}
	m, err := tenantdom.NewMembership(u.ID(), tn.ID(), role, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.tenants.CreateMembership(f.ctx, m); err != nil {
		f.t.Fatal(err)
	}
	return tn
}

// session is one the organization's own connection issued, confirmed by the
// provider confirmedAgo ago.
func (f *companyFixture) session(u *userdom.User, tid shared.ID, confirmedAgo time.Duration) *sessiondom.Session {
	f.t.Helper()
	s, err := sessiondom.New(u.ID(), "tok-"+uniqueSuffix(), "203.0.113.5", "test", time.Hour)
	if err != nil {
		f.t.Fatal(err)
	}
	s.SetAuthMethod(sessiondom.AuthMethodSSO)
	s.SetIDPTenant(tid)
	s.SetFederatedBinding("https://login.example.test/dir", "", uniqueSuffix())
	if err := f.svc.sessionRepo.Create(f.ctx, s); err != nil {
		f.t.Fatal(err)
	}
	f.exec(`UPDATE sessions SET step_up_at = NOW() - make_interval(secs => $2) WHERE id = $1`, s.ID().String(), confirmedAgo.Seconds())
	return s
}

func (f *companyFixture) actx(u *userdom.User, s *sessiondom.Session) auditapp.AuditContext {
	return auditapp.AuditContext{ActorID: u.ID().String(), ActorEmail: u.Email(), SessionID: s.ID().String(), ActorIP: "203.0.113.5"}
}

func (f *companyFixture) send(u *userdom.User, s *sessiondom.Session) (string, error) {
	f.t.Helper()
	if _, err := f.svc.RequestSetupEmailCode(f.ctx, f.actx(u, s), u.ID().String(), s.ID().String()); err != nil {
		return "", err
	}
	if len(f.mail.codes) == 0 {
		f.t.Fatal("no code was mailed")
	}
	return f.mail.codes[len(f.mail.codes)-1], nil
}

func (f *companyFixture) begin(u *userdom.User, s *sessiondom.Session, p SetupProof) (*MFASetup, error) {
	return f.svc.BeginMFASetupWithProof(f.ctx, f.actx(u, s), u.ID().String(), s.ID().String(), p, "")
}

func (f *companyFixture) enable(u *userdom.User, s *sessiondom.Session, setupToken, code string) ([]string, error) {
	codes, activated, err := f.svc.EnableMFAWithProof(f.ctx, f.actx(u, s), u.ID().String(), s.ID().String(), SetupProof{}, setupToken, code)
	if activated != (err == nil) {
		f.t.Fatalf("activated = %v with error %v", activated, err)
	}
	return codes, err
}

// setUp turns an authenticator on through the company's sign-in and returns
// its secret and recovery codes.
func (f *companyFixture) setUp(u *userdom.User, s *sessiondom.Session) (string, []string) {
	f.t.Helper()
	code, err := f.send(u, s)
	if err != nil {
		f.t.Fatalf("send code: %v", err)
	}
	setup, err := f.begin(u, s, SetupProof{EmailCode: code})
	if err != nil {
		f.t.Fatalf("setup: %v", err)
	}
	rc, err := f.enable(u, s, setup.SetupToken, f.totpNow(u, setup.Secret))
	if err != nil {
		f.t.Fatalf("enable: %v", err)
	}
	return setup.Secret, rc
}

// totpNow is a current code that was not used before.
func (f *companyFixture) totpNow(u *userdom.User, secret string) string {
	f.t.Helper()
	f.exec(`UPDATE user_mfa SET last_used_step = 0 WHERE user_id = $1`, u.ID().String())
	code, err := totp.Code(secret, time.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	return code
}

// factor is the account's authenticator, the zero value when there is none.
func (f *companyFixture) factor(u *userdom.User) *mfa.Factor {
	f.t.Helper()
	got, err := f.svc.mfaRepo.GetFactor(f.ctx, u.ID())
	if errors.Is(err, mfa.ErrFactorNotFound) {
		return &mfa.Factor{}
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return got
}

func (f *companyFixture) unlock(u *userdom.User) {
	f.t.Helper()
	f.exec(`UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = $1`, u.ID().String())
}

func TestOwnerSetsUpCode_NeedsNewSignInAndMail(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)

	stale := f.session(u, tn.ID(), 11*time.Minute)
	if _, err := f.send(u, stale); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("old sign-in: %v, want ErrReauthRequired", err)
	}
	s := f.session(u, tn.ID(), time.Minute)
	refused := func(name string, sess *sessiondom.Session, p SetupProof) {
		t.Helper()
		if _, err := f.begin(u, sess, p); err == nil {
			t.Fatalf("%s: setup accepted", name)
		}
	}
	refused("no code", s, SetupProof{})
	code, err := f.send(u, s)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	refused("another session's code", f.session(u, tn.ID(), time.Minute), SetupProof{EmailCode: code})
	u2 := f.companyUser()
	s2 := f.session(u2, f.org(u2, tenantdom.RoleOwner, true).ID(), time.Minute)
	if _, err := f.begin(u2, s2, SetupProof{EmailCode: code}); err == nil {
		t.Fatal("another person's code accepted")
	}
	for i := 0; i < mfa.ProofMaxAttempts; i++ {
		f.unlock(u) // the tries also count towards the account lockout
		if _, err := f.begin(u, s, SetupProof{EmailCode: wrong}); !errors.Is(err, ErrSetupCodeInvalid) {
			t.Fatalf("wrong code: %v", err)
		}
	}
	f.unlock(u)
	refused("sixth try", s, SetupProof{EmailCode: code})
	f.unlock(u)

	older, err := f.send(u, s)
	if err != nil {
		t.Fatal(err)
	}
	newer, err := f.send(u, s)
	if err != nil {
		t.Fatal(err)
	}
	if older != newer {
		refused("older after new", s, SetupProof{EmailCode: older})
	}
	f.exec(`UPDATE user_proof_codes SET expires_at = NOW() - interval '1 second' WHERE user_id = $1`, u.ID().String())
	refused("expired", s, SetupProof{EmailCode: newer})
	f.unlock(u)

	good, err := f.send(u, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.begin(u, s, SetupProof{EmailCode: good}); err != nil {
		t.Fatalf("good code: %v", err)
	}
	refused("used", s, SetupProof{EmailCode: good})
}

func TestOwnerSetsUpCode_OnlyOwnersOfThisOrganization(t *testing.T) {
	f := newCompanyFixture(t)
	// The allowed case first: without it every refusal below proves nothing.
	owner := f.companyUser()
	if _, err := f.send(owner, f.session(owner, f.org(owner, tenantdom.RoleOwner, true).ID(), time.Minute)); err != nil {
		t.Fatalf("owner: %v", err)
	}
	for _, role := range []tenantdom.Role{tenantdom.RoleAdmin, tenantdom.RoleMember, tenantdom.RoleViewer} {
		u := f.companyUser()
		tn := f.org(u, role, true)
		if _, err := f.send(u, f.session(u, tn.ID(), time.Minute)); !errors.Is(err, ErrMFANotSupported) {
			t.Fatalf("%s: %v", role, err)
		}
	}
	// An owner elsewhere, in a session another organization's connection issued.
	u := f.companyUser()
	f.org(u, tenantdom.RoleOwner, true)
	member := f.org(u, tenantdom.RoleMember, false)
	mailed := len(f.mail.codes)
	_, oerr := f.send(u, f.session(u, member.ID(), time.Minute))
	var need *SetupCodeNeededError
	if !errors.As(oerr, &need) || need.Reason != SetupReasonOtherOrganization || len(f.mail.codes) != mailed {
		t.Fatalf("other connection: %v", oerr)
	}
	// An owner who was suspended after the code was mailed.
	u = f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	s := f.session(u, tn.ID(), time.Minute)
	code, err := f.send(u, s)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE tenant_members SET status = 'suspended', suspended_at = NOW() WHERE user_id = $1 AND tenant_id = $2`,
		u.ID().String(), tn.ID().String())
	if _, err := f.begin(u, s, SetupProof{EmailCode: code}); err == nil {
		t.Fatal("suspended owner accepted")
	}
}

func TestOwnerSetsUpCode_NeverOverAnExistingOne(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	s := f.session(u, tn.ID(), time.Minute)
	f.setUp(u, s)
	before := f.factor(u)

	code, err := f.send(u, s)
	if err != nil {
		t.Fatal(err)
	}
	setup, err := f.begin(u, s, SetupProof{EmailCode: code})
	if err == nil && (!setup.Existing || setup.Secret != "") {
		t.Fatalf("a second setup showed a secret: %+v", setup)
	}
	if after := f.factor(u); after.SecretEncrypted != before.SecretEncrypted || after.PendingSecretEncrypted != "" {
		t.Fatal("the authenticator changed")
	}
}

func TestOwnerSetsUpCode_TellsTheAccount(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	other := f.session(u, tn.ID(), time.Hour)
	_, rc := f.setUp(u, f.session(u, tn.ID(), time.Minute))
	if len(rc) != 10 {
		t.Fatalf("recovery codes: %d", len(rc))
	}
	if n := f.count(`SELECT COUNT(*) FROM sessions WHERE id = $1 AND status = 'active'`, other.ID().String()); n != 0 {
		t.Fatal("the other session survived")
	}
	if n := f.count(`SELECT COUNT(*) FROM audit_logs WHERE actor_id = $1 AND action = 'auth.mfa_enabled'
		AND metadata->>'via' = 'company_sign_in' AND metadata->>'proof' = 'mail'`, u.ID().String()); n != 1 {
		t.Fatalf("audit entries: %d", n)
	}
	if to := f.mail.to; to[len(to)-1] != u.Email() {
		t.Fatalf("mailed %q, want the account's own address", to[len(to)-1])
	}
}

func TestCompanyFactor_SecondOrganization(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	a := f.org(u, tenantdom.RoleOwner, true)
	b := f.org(u, tenantdom.RoleOwner, true)
	secret, _ := f.setUp(u, f.session(u, a.ID(), time.Minute))
	if got := f.factor(u); !got.CountsIn(a.ID()) || got.CountsIn(b.ID()) {
		t.Fatalf("after A: %+v", got)
	}

	sb := f.session(u, b.ID(), time.Minute)
	code, err := f.send(u, sb)
	if err != nil {
		t.Fatal(err)
	}
	setup, err := f.begin(u, sb, SetupProof{EmailCode: code})
	if err != nil || !setup.Existing || setup.Secret != "" {
		t.Fatalf("second organization: %+v %v", setup, err)
	}
	rc, err := f.enable(u, sb, "", f.totpNow(u, secret))
	if err != nil {
		t.Fatalf("add organization: %v", err)
	}
	if len(rc) != 0 {
		t.Fatal("adding an organization issued recovery codes")
	}
	if got := f.factor(u); !got.CountsIn(a.ID()) || !got.CountsIn(b.ID()) {
		t.Fatalf("after B: %+v", got)
	}

	f.exec(`DELETE FROM user_mfa_organizations WHERE user_id = $1`, u.ID().String())
	if got := f.factor(u); got.CountsIn(a.ID()) || got.CountsIn(b.ID()) || got.AccountWide() {
		t.Fatalf("no row must mean nowhere: %+v", got)
	}
}

func TestSetupCode_FromConsole(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	s := f.session(u, tn.ID(), time.Hour) // no new sign-in is asked for
	f.mail.off = true
	_, err := f.send(u, s)
	var need *SetupCodeNeededError
	if !errors.As(err, &need) || need.Reason != SetupReasonNoMail {
		t.Fatalf("without mail: %v", err)
	}
	admin := shared.NewID()
	code, expires, err := f.svc.IssueSetupCode(f.ctx, f.actx(u, s), admin, u.ID(), tn.ID())
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(expires); d < 59*time.Minute || d > time.Hour {
		t.Fatalf("lives %s", d)
	}
	if n := f.count(`SELECT COUNT(*) FROM audit_logs WHERE resource_id = $1 AND action = 'platform_user.setup_code_issued'`, u.ID().String()); n != 1 {
		t.Fatalf("audit entries: %d", n)
	}
	setup, err := f.begin(u, s, SetupProof{SetupCode: code})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.enable(u, s, setup.SetupToken, f.totpNow(u, setup.Secret)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.begin(u, s, SetupProof{SetupCode: code}); err == nil {
		t.Fatal("used twice")
	}
}

func TestEmailCode_Limits(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	s := f.session(u, f.org(u, tenantdom.RoleOwner, true).ID(), time.Minute)
	for i := 0; i < mfa.ProofMailPerHour; i++ {
		if _, err := f.send(u, s); err != nil {
			t.Fatalf("code %d: %v", i, err)
		}
	}
	if _, err := f.send(u, s); !errors.Is(err, mfa.ErrProofCodeLimit) {
		t.Fatalf("sixth in an hour: %v", err)
	}
	f.exec(`UPDATE user_proof_codes SET created_at = NOW() - interval '2 hours' WHERE user_id = $1`, u.ID().String())
	for i := 0; i < mfa.ProofMailPerHour; i++ {
		if _, err := f.send(u, s); err != nil {
			t.Fatalf("next hour, code %d: %v", i, err)
		}
	}
	f.exec(`UPDATE user_proof_codes SET created_at = NOW() - interval '2 hours' WHERE user_id = $1`, u.ID().String())
	if _, err := f.send(u, s); !errors.Is(err, mfa.ErrProofCodeLimit) {
		t.Fatalf("eleventh in a day: %v", err)
	}
}

// An authenticator set up through the company's sign-in opens only that
// organization, at every place that looks at a second factor. Each row is one
// such place.
func TestCompanyFactor_CountsOnlyHere(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	here := f.org(u, tenantdom.RoleOwner, true)
	there := f.org(u, tenantdom.RoleOwner, true)
	secret, _ := f.setUp(u, f.session(u, here.ID(), time.Minute))

	// The invited owner sets a password ("Forgot password") and signs in
	// with it and the code.
	const pw = "Company-factor-pw-1"
	hash, err := f.svc.passwordHasher.Hash(pw)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE users SET password_hash = $2, auth_provider = 'local', email_verified = TRUE WHERE id = $1`, u.ID().String(), hash)
	login, err := f.svc.Login(f.ctx, LoginInput{Email: u.Email(), Password: pw, IPAddress: "203.0.113.5", UserAgent: "test"})
	if err != nil || login.MFAChallenge == nil {
		t.Fatalf("login: %+v %v", login, err)
	}
	done, err := f.svc.VerifyMFALogin(f.ctx, VerifyMFAInput{Token: login.MFAChallenge.Token, Code: f.totpNow(u, secret), IPAddress: "203.0.113.5", UserAgent: "test"})
	if err != nil {
		t.Fatal(err)
	}
	sid, err := shared.IDFromString(done.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := f.svc.sessionRepo.GetByID(f.ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if !sess.SecondStepLimited() {
		t.Error("the session does not record the limited second step")
	}

	rows := map[string]func(tid shared.ID) (bool, error){
		"organization requires two-factor": func(tid shared.ID) (bool, error) {
			err := f.svc.enforceMFAPolicy(f.ctx, sess, u.ID(), tid.String())
			if errors.Is(err, ErrMFAEnrollmentRequired) {
				return false, nil
			}
			return err == nil, err
		},
		"second factor proven (personal and outside rules)": func(tid shared.ID) (bool, error) {
			return f.svc.secondFactorProven(f.ctx, sess, u.ID(), tid.String())
		},
		"proof recorded for a new connection": func(tid shared.ID) (bool, error) {
			p, err := f.svc.SessionProof(f.ctx, u.ID(), tid, sess.ID().String())
			return p == mfa.ProofFactor, err
		},
		"owner with a second factor (single sign-on enforcement)": func(tid shared.ID) (bool, error) {
			return postgres.NewSSOEnforcementRepository(f.db).HasOwnerWithSecondFactor(f.ctx, tid)
		},
		"candidate for ownership": func(tid shared.ID) (bool, error) {
			var mid string
			if err := f.sqlDB.QueryRowContext(f.ctx, `SELECT id FROM tenant_members WHERE tenant_id = $1 AND user_id = $2`,
				tid.String(), u.ID().String()).Scan(&mid); err != nil {
				return false, err
			}
			id, err := shared.IDFromString(mid)
			if err != nil {
				return false, err
			}
			c, err := postgres.NewOwnershipTransferRepository(f.db).OwnershipCandidate(f.ctx, tid, id)
			if err != nil {
				return false, err
			}
			return c.MFAEnabled, nil
		},
		"a fresh code": func(tid shared.ID) (bool, error) {
			err := f.svc.VerifyFreshTOTP(f.ctx, u.ID().String(), tid.String(), f.totpNow(u, secret))
			if errors.Is(err, ErrTOTPNotEnrolled) {
				return false, nil
			}
			return err == nil, err
		},
		"identity provider binding": func(tid shared.ID) (bool, error) {
			// Without the password set below, so only the factor can answer.
			f.exec(`UPDATE users SET password_hash = NULL, auth_provider = 'oidc' WHERE id = $1`, u.ID().String())
			defer f.exec(`UPDATE users SET password_hash = $2, auth_provider = 'local' WHERE id = $1`, u.ID().String(), hash)
			return f.svc.hasOwnSignIn(f.ctx, u.ID(), tid)
		},
		"security overview": func(tid shared.ID) (bool, error) {
			c, err := postgres.NewSecurityOverviewRepository(f.db).Counts(f.ctx, tid, time.Now())
			return c.AdminsWithoutMFA == 0, err
		},
		"member list": func(tid shared.ID) (bool, error) {
			res, err := f.tenants.SearchMembersWithUserInfo(f.ctx, tid, tenantdom.MemberSearchFilters{Search: u.Email(), Limit: 5})
			if err != nil || len(res.Members) != 1 {
				return false, fmt.Errorf("search members: %v", err)
			}
			return res.Members[0].MFAStatus == "enabled", nil
		},
		"connections and keys the rule would end": func(tid shared.ID) (bool, error) {
			key := shared.NewID()
			f.exec(`INSERT INTO api_keys (id, tenant_id, user_id, name, key_hash, key_prefix, status) VALUES ($1, $2, $3, $4, $5, 'oct_test', 'active')`,
				key.String(), tid.String(), u.ID().String(), "k-"+key.String(), "hash-"+key.String())
			_, keys, err := postgres.NewMFAAccessRepository(f.db).WithoutFactor(f.ctx, tid)
			return !slices.ContainsFunc(keys, func(a mfa.Access) bool { return a.ID == key.String() }), err
		},
		"owners who stay in without the connection": func(tid shared.ID) (bool, error) {
			conn := shared.NewID()
			f.exec(`INSERT INTO tenant_identity_providers (id, tenant_id, provider, display_name, client_id, client_secret_encrypted)
				VALUES ($1, $2, 'okta', 'c', 'client', 'x')`, conn.String(), tid.String())
			f.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{security,sso_enforced}', 'true') WHERE id = $1`, tid.String())
			got, err := postgres.NewConnectionUsageRepository(f.db).ConnectionUsage(f.ctx,
				identityprovider.UsageQuery{TenantID: tid, ConnectionID: conn.String()})
			return got.OwnersStillIn == 1, err
		},
	}
	for name, counts := range rows {
		got, err := counts(here.ID())
		if err != nil || !got {
			t.Errorf("%s: here = %v, %v; want yes", name, got, err)
		}
		got, err = counts(there.ID())
		if err != nil || got {
			t.Errorf("%s: elsewhere = %v, %v; want no", name, got, err)
		}
	}
	if on, err := f.svc.TwoStepEnabled(f.ctx, u.ID()); err != nil || on {
		t.Errorf("promotion to the console: %v, %v; want no", on, err)
	}
}
