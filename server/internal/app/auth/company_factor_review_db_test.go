package auth

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/totp"
)

const reviewPassword = "Company-factor-pw-1"

// givePassword is the invited owner after "Forgot password".
func (f *companyFixture) givePassword(u *userdom.User) {
	f.t.Helper()
	hash, err := f.svc.passwordHasher.Hash(reviewPassword)
	if err != nil {
		f.t.Fatal(err)
	}
	f.exec(`UPDATE users SET password_hash = $2, auth_provider = 'local', email_verified = TRUE WHERE id = $1`, u.ID().String(), hash)
}

// signIn signs in with the password and a code of the authenticator.
func (f *companyFixture) signIn(u *userdom.User, secret string) *sessiondom.Session {
	f.t.Helper()
	login, err := f.svc.Login(f.ctx, LoginInput{Email: u.Email(), Password: reviewPassword, IPAddress: "203.0.113.5", UserAgent: "test"})
	if err != nil || login.MFAChallenge == nil {
		f.t.Fatalf("login: %+v %v", login, err)
	}
	done, err := f.svc.VerifyMFALogin(f.ctx, VerifyMFAInput{Token: login.MFAChallenge.Token, Code: f.totpNow(u, secret), IPAddress: "203.0.113.5", UserAgent: "test"})
	if err != nil {
		f.t.Fatal(err)
	}
	sid, err := shared.IDFromString(done.SessionID)
	if err != nil {
		f.t.Fatal(err)
	}
	sess, err := f.svc.sessionRepo.GetByID(f.ctx, sid)
	if err != nil {
		f.t.Fatal(err)
	}
	return sess
}

func needs(t *testing.T, err error) string {
	t.Helper()
	var need *SetupCodeNeededError
	if !errors.As(err, &need) {
		return ""
	}
	return need.Reason
}

// An owner without a password cannot get in once the company's sign-in breaks:
// an authenticator that counts only in some organizations opens nothing alone.
func TestRequireSSO_CompanyOnlyOwnerIsNoEmergencyWay(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, false)
	f.setUp(u, f.session(u, tn.ID(), time.Minute))
	repo := postgres.NewSSOEnforcementRepository(f.db)

	got, err := repo.HasOwnerWithSecondFactor(f.ctx, tn.ID())
	if err != nil || got {
		t.Fatalf("owner without a password: %v, %v; want no", got, err)
	}
	f.givePassword(u)
	if got, err = repo.HasOwnerWithSecondFactor(f.ctx, tn.ID()); err != nil || !got {
		t.Fatalf("owner with a password: %v, %v; want yes", got, err)
	}
}

func TestLimitedFactor_ReplaceWithOwnPassword(t *testing.T) {
	for name, orphaned := range map[string]bool{"counts in one organization": false, "its organization is gone": true} {
		t.Run(name, func(t *testing.T) {
			f := newCompanyFixture(t)
			u := f.companyUser()
			a := f.org(u, tenantdom.RoleOwner, true)
			secret, recovery := f.setUp(u, f.session(u, a.ID(), time.Minute))
			f.givePassword(u)
			b := f.org(u, tenantdom.RoleMember, true)
			if orphaned {
				f.exec(`DELETE FROM user_mfa_organizations WHERE user_id = $1`, u.ID().String())
			}
			old := f.signIn(u, secret)
			actx := f.actx(u, old)
			uid := u.ID().String()

			if _, err := f.svc.BeginMFAReplacement(f.ctx, uid, "not-the-password", recovery[0], ""); err == nil {
				t.Fatal("wrong password accepted")
			}
			f.unlock(u)
			if _, err := f.svc.BeginMFAReplacement(f.ctx, uid, reviewPassword, "000000-nope", ""); !errors.Is(err, ErrMFACodeInvalid) {
				t.Fatalf("wrong recovery code: %v", err)
			}
			f.unlock(u)
			setup, err := f.svc.BeginMFAReplacement(f.ctx, uid, reviewPassword, recovery[0], "")
			if err != nil {
				t.Fatalf("replace: %v", err)
			}
			if _, err := f.svc.ConfirmMFAReplacement(f.ctx, actx, uid, f.totpNow(u, setup.Secret)); err != nil {
				t.Fatalf("confirm: %v", err)
			}
			if !f.factor(u).AccountWide() {
				t.Fatal("the new authenticator is still limited")
			}
			if ok, err := f.svc.secondFactorProven(f.ctx, old, u.ID(), b.ID().String()); err != nil || ok {
				t.Fatalf("the old session was lifted: %v, %v", ok, err)
			}
			fresh := f.signIn(u, setup.Secret)
			if err := f.svc.enforceMFAPolicy(f.ctx, fresh, u.ID(), b.ID().String()); err != nil {
				t.Fatalf("after a new sign-in: %v", err)
			}
		})
	}
}

// Where the authenticator counts, it is what a step-up asks for.
func TestStepUp_LimitedFactorStillAskedWhereItCounts(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	a := f.org(u, tenantdom.RoleOwner, true)
	b := f.org(u, tenantdom.RoleOwner, false)
	secret, _ := f.setUp(u, f.session(u, a.ID(), time.Minute))
	uid := u.ID().String()
	stepUp := func(s *sessiondom.Session, tid shared.ID, p StepUpProof) error {
		actx := f.actx(u, s)
		actx.TenantID = tid.String()
		_, err := f.svc.StepUp(f.ctx, actx, uid, s.ID().String(), p)
		return err
	}
	if err := stepUp(f.session(u, a.ID(), time.Hour), a.ID(), StepUpProof{TOTP: f.totpNow(u, secret)}); err != nil {
		t.Fatalf("company session: %v", err)
	}
	f.givePassword(u)
	s := f.signIn(u, secret)
	if err := stepUp(s, a.ID(), StepUpProof{Password: reviewPassword}); !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("password alone where the authenticator counts: %v", err)
	}
	if err := stepUp(s, b.ID(), StepUpProof{Password: reviewPassword}); err != nil {
		t.Fatalf("elsewhere the account is as one without it: %v", err)
	}
}

func TestSetupCode_ForNewPhoneAndSecondOrganization(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	a := f.org(u, tenantdom.RoleOwner, true)
	b := f.org(u, tenantdom.RoleOwner, true)
	secret, recovery := f.setUp(u, f.session(u, a.ID(), time.Minute))
	f.mail.off = true
	admin := shared.NewID()
	issue := func(s *sessiondom.Session, tid shared.ID) SetupProof {
		t.Helper()
		code, _, err := f.svc.IssueSetupCode(f.ctx, f.actx(u, s), admin, u.ID(), tid)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		return SetupProof{SetupCode: code}
	}

	sb := f.session(u, b.ID(), time.Hour)
	setup, err := f.begin(u, sb, issue(sb, b.ID()))
	if err != nil || !setup.Existing {
		t.Fatalf("second organization: %+v %v", setup, err)
	}
	if _, err := f.enable(u, sb, "", f.totpNow(u, secret)); err != nil {
		t.Fatalf("add second organization: %v", err)
	}
	if got := f.factor(u); !got.CountsIn(b.ID()) || got.AccountWide() {
		t.Fatalf("factor: %+v", got)
	}

	s := f.session(u, a.ID(), time.Hour)
	replace := func(p SetupProof, code string) (*MFASetup, error) {
		return f.svc.ReplaceMFAForSession(f.ctx, f.actx(u, s), u.ID().String(), "", p, code, "")
	}
	proof := issue(s, a.ID())
	if _, err := replace(proof, ""); err == nil {
		t.Fatal("the setup code alone replaced the authenticator")
	}
	f.unlock(u)
	if _, err := replace(proof, recovery[0]); err != nil {
		t.Fatalf("lost phone without mail: %v", err)
	}
}

type fixedOwners []ssochange.OwnerContact

func (o fixedOwners) ListActiveOwners(context.Context, shared.ID) ([]ssochange.OwnerContact, error) {
	return o, nil
}

func TestSetupCode_TellsTheOwner(t *testing.T) {
	f := newCompanyFixture(t)
	u, other := f.companyUser(), f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	inApp := &passwordNoticeInApp{}
	f.svc.SetCompanySetupNotices(inApp, fixedOwners{
		{UserID: u.ID(), Email: u.Email()}, {UserID: other.ID(), Email: other.Email()},
	})
	s := f.session(u, tn.ID(), time.Hour)
	if _, _, err := f.svc.IssueSetupCode(f.ctx, f.actx(u, s), shared.NewID(), u.ID(), tn.ID()); err != nil {
		t.Fatal(err)
	}
	told := map[shared.ID]bool{}
	for _, n := range inApp.got {
		if n.Message == nil || n.Message.Code != "mfa.setup_code_issued" || n.AudienceID == nil {
			t.Fatalf("notice: %+v", n)
		}
		told[*n.AudienceID] = true
	}
	if !told[u.ID()] || !told[other.ID()] {
		t.Fatalf("told %v, want the owner and the other owner", told)
	}
	for _, to := range []string{u.Email(), other.Email()} {
		if !slices.Contains(f.mail.issued, to) {
			t.Errorf("no mail to %s: %v", to, f.mail.issued)
		}
	}
}

func TestEmailCode_IsAudited(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	s := f.session(u, f.org(u, tenantdom.RoleOwner, true).ID(), time.Minute)
	for i := 0; i < mfa.ProofMailPerHour; i++ {
		if _, err := f.send(u, s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.send(u, s); !errors.Is(err, mfa.ErrProofCodeLimit) {
		t.Fatalf("sixth: %v", err)
	}
	const q = `SELECT COUNT(*) FROM audit_logs WHERE actor_id = $1 AND action = 'auth.setup_code_requested' AND result = $2`
	if ok, refused := f.count(q, u.ID().String(), "success"), f.count(q, u.ID().String(), "failure"); ok != mfa.ProofMailPerHour || refused != 1 {
		t.Fatalf("audit: %d asked, %d refused", ok, refused)
	}
	for _, code := range f.mail.codes {
		if n := f.count(`SELECT COUNT(*) FROM audit_logs a WHERE actor_id = $1 AND to_jsonb(a)::text ~ ('\m' || $2 || '\M')`, u.ID().String(), code); n != 0 {
			t.Fatal("a code is in the audit trail")
		}
	}
}

func TestEmailCode_SendingFails(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	s := f.session(u, f.org(u, tenantdom.RoleOwner, true).ID(), time.Minute)
	f.mail.fail = true
	for i := 0; i <= mfa.ProofMailPerHour; i++ {
		if _, err := f.send(u, s); needs(t, err) != SetupReasonNoMail {
			t.Fatalf("try %d: %v", i+1, err)
		}
	}
	f.mail.fail = false
	if _, err := f.send(u, s); err != nil {
		t.Fatalf("mail works again: %v", err)
	}
}

// racingMFARepo changes the stored factor between the read and the write that
// follows it, as a second request would.
type racingMFARepo struct {
	mfa.Repository
	afterRead func(*mfa.Factor)
}

func (r racingMFARepo) GetFactor(ctx context.Context, id shared.ID) (*mfa.Factor, error) {
	f, err := r.Repository.GetFactor(ctx, id)
	if err == nil {
		r.afterRead(f)
	}
	return f, err
}

// The secret that becomes active is the one the code was checked against.
func TestActivate_OnlyTheCheckedSecret(t *testing.T) {
	f := newCompanyFixture(t)
	real := f.svc.mfaRepo
	swapPending := func(u *userdom.User) {
		other, err := totp.GenerateSecret()
		if err != nil {
			t.Fatal(err)
		}
		enc, err := f.svc.mfaEncryptor.EncryptString(other)
		if err != nil {
			t.Fatal(err)
		}
		if err := real.SavePendingSecret(f.ctx, u.ID(), enc); err != nil {
			t.Fatal(err)
		}
	}
	// racing swaps the pending secret after every read, once one is pending.
	racing := func(u *userdom.User) {
		f.svc.mfaRepo = racingMFARepo{Repository: real, afterRead: func(got *mfa.Factor) {
			if got.PendingSecretEncrypted != "" {
				swapPending(u)
			}
		}}
	}
	passwordUser := func() *userdom.User {
		u := f.companyUser()
		f.exec(`DELETE FROM user_identities WHERE user_id = $1`, u.ID().String())
		f.givePassword(u)
		return u
	}

	t.Run("first setup with a password", func(t *testing.T) {
		defer func() { f.svc.mfaRepo = real }()
		u := passwordUser()
		setup, err := f.svc.BeginMFASetup(f.ctx, u.ID().String(), "")
		if err != nil {
			t.Fatal(err)
		}
		code := f.totpNow(u, setup.Secret)
		racing(u)
		_, err = f.svc.EnableMFA(f.ctx, f.actx(u, f.session(u, f.org(u, tenantdom.RoleOwner, false).ID(), time.Minute)), u.ID().String(), reviewPassword, code)
		if !errors.Is(err, ErrMFANoPendingSetup) || f.factor(u).Enabled {
			t.Fatalf("another secret became active: %v", err)
		}
	})

	t.Run("replacement, then company setup and replacement", func(t *testing.T) {
		defer func() { f.svc.mfaRepo = real }()
		u := passwordUser()
		setup, err := f.svc.BeginMFASetup(f.ctx, u.ID().String(), "")
		if err != nil {
			t.Fatal(err)
		}
		actx := f.actx(u, f.session(u, f.org(u, tenantdom.RoleOwner, false).ID(), time.Minute))
		recovery, err := f.svc.EnableMFA(f.ctx, actx, u.ID().String(), reviewPassword, f.totpNow(u, setup.Secret))
		if err != nil {
			t.Fatal(err)
		}
		next, err := f.svc.BeginMFAReplacement(f.ctx, u.ID().String(), reviewPassword, recovery[0], "")
		if err != nil {
			t.Fatal(err)
		}
		before := f.factor(u).SecretEncrypted
		code := f.totpNow(u, next.Secret)
		racing(u)
		if _, err := f.svc.ConfirmMFAReplacement(f.ctx, actx, u.ID().String(), code); !errors.Is(err, ErrMFANoPendingSetup) {
			t.Fatalf("replacement: %v", err)
		}
		f.svc.mfaRepo = real
		if f.factor(u).SecretEncrypted != before {
			t.Fatal("another secret replaced the authenticator")
		}

		c := f.companyUser()
		s := f.session(c, f.org(c, tenantdom.RoleOwner, true).ID(), time.Minute)
		mailed, err := f.send(c, s)
		if err != nil {
			t.Fatal(err)
		}
		shown, err := f.begin(c, s, SetupProof{EmailCode: mailed})
		if err != nil {
			t.Fatal(err)
		}
		code = f.totpNow(c, shown.Secret)
		racing(c)
		if _, err := f.enable(c, s, shown.SetupToken, code); !errors.Is(err, ErrMFANoPendingSetup) {
			t.Fatalf("company setup: %v", err)
		}
		f.svc.mfaRepo = real
		if f.factor(c).Enabled {
			t.Fatal("another secret became active")
		}
	})

	t.Run("a first setup never writes over an active one", func(t *testing.T) {
		defer func() { f.svc.mfaRepo = real }()
		u := passwordUser()
		setup, err := f.svc.BeginMFASetup(f.ctx, u.ID().String(), "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.EnableMFA(f.ctx, f.actx(u, f.session(u, f.org(u, tenantdom.RoleOwner, false).ID(), time.Minute)), u.ID().String(), reviewPassword, f.totpNow(u, setup.Secret)); err != nil {
			t.Fatal(err)
		}
		// A read from before the other request turned it on.
		f.svc.mfaRepo = racingMFARepo{Repository: real, afterRead: func(got *mfa.Factor) { got.Enabled = false }}
		if _, err := f.svc.BeginMFASetup(f.ctx, u.ID().String(), ""); !errors.Is(err, ErrMFAAlreadyEnabled) {
			t.Errorf("setup over an active authenticator: %v", err)
		}
		f.svc.mfaRepo = real
		if f.factor(u).PendingSecretEncrypted != "" {
			t.Fatal("a secret was left pending on an active authenticator")
		}
	})
}

func TestOwnerSetsUpCode_FormerOwnerAndOtherSession(t *testing.T) {
	f := newCompanyFixture(t)
	for name, lose := range map[string]func(u *userdom.User, tn *tenantdom.Tenant){
		"removed": func(u *userdom.User, tn *tenantdom.Tenant) {
			f.exec(`DELETE FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`, u.ID().String(), tn.ID().String())
		},
		"made admin": func(u *userdom.User, tn *tenantdom.Tenant) {
			m, err := f.tenants.GetMembership(f.ctx, u.ID(), tn.ID())
			if err != nil {
				t.Fatal(err)
			}
			if err := m.UpdateRole(tenantdom.RoleAdmin); err != nil {
				t.Fatal(err)
			}
			if err := f.tenants.UpdateMembership(f.ctx, m); err != nil {
				t.Fatal(err)
			}
		},
	} {
		u := f.companyUser()
		tn := f.org(u, tenantdom.RoleOwner, true)
		s := f.session(u, tn.ID(), time.Minute)
		code, err := f.send(u, s)
		if err != nil {
			t.Fatal(err)
		}
		lose(u, tn)
		if _, err := f.begin(u, s, SetupProof{EmailCode: code}); err == nil {
			t.Errorf("%s after the code was mailed: accepted", name)
		}
	}

	u := f.companyUser()
	a := f.org(u, tenantdom.RoleOwner, true)
	b := f.org(u, tenantdom.RoleOwner, true)
	code, err := f.send(u, f.session(u, a.ID(), time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.begin(u, f.session(u, b.ID(), time.Minute), SetupProof{EmailCode: code}); !errors.Is(err, ErrSetupCodeInvalid) {
		t.Errorf("the code in the other organization's session: %v", err)
	}
}

func TestEmailCode_TwoUsesAtOnce(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	s := f.session(u, f.org(u, tenantdom.RoleOwner, true).ID(), time.Minute)
	code, err := f.send(u, s)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	got := make([]error, 2)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, got[i] = f.begin(u, s, SetupProof{EmailCode: code})
		}()
	}
	wg.Wait()
	if (got[0] == nil) == (got[1] == nil) {
		t.Fatalf("one code, two requests: %v / %v", got[0], got[1])
	}
}

// A second click on "add this organization" sends a code already used: it is
// refused without counting as a wrong one.
func TestAddOrganization_ReplayedCodeIsNoFailure(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	a := f.org(u, tenantdom.RoleOwner, true)
	b := f.org(u, tenantdom.RoleOwner, true)
	secret, _ := f.setUp(u, f.session(u, a.ID(), time.Minute))
	sb := f.session(u, b.ID(), time.Minute)
	mailed, err := f.send(u, sb)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.begin(u, sb, SetupProof{EmailCode: mailed}); err != nil {
		t.Fatal(err)
	}
	code := f.totpNow(u, secret)
	f.exec(`UPDATE user_mfa SET last_used_step = $2 WHERE user_id = $1`, u.ID().String(), time.Now().Unix()/30+2)
	if _, err := f.enable(u, sb, "", code); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("replayed code: %v", err)
	}
	if n := f.count(`SELECT COALESCE(sum(failures), 0) FROM sign_in_doors WHERE user_id = $1`, u.ID().String()); n != 0 {
		t.Fatalf("counted %d failures", n)
	}
}

// A suspended membership is still the person's organization.
func TestLimitedFactor_SuspendedMembershipCounts(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	a := f.org(u, tenantdom.RoleOwner, true)
	s := f.session(u, a.ID(), time.Minute)
	f.setUp(u, s)
	if err := f.svc.accountActsAllowed(f.ctx, u.ID(), s.ID().String()); err != nil {
		t.Fatalf("one organization: %v", err)
	}
	b := f.org(u, tenantdom.RoleMember, false)
	f.exec(`UPDATE tenant_members SET status = 'suspended', suspended_at = NOW() WHERE user_id = $1 AND tenant_id = $2`,
		u.ID().String(), b.ID().String())
	if err := f.svc.accountActsAllowed(f.ctx, u.ID(), s.ID().String()); !errors.Is(err, ErrFactorCountsElsewhere) {
		t.Fatalf("suspended elsewhere: %v", err)
	}
}

func TestOwnerSetsUpCode_TellsTheOtherOwners(t *testing.T) {
	f := newCompanyFixture(t)
	u, other := f.companyUser(), f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	inApp := &passwordNoticeInApp{}
	f.svc.SetCompanySetupNotices(inApp, fixedOwners{
		{UserID: u.ID(), Email: u.Email()}, {UserID: other.ID(), Email: other.Email()},
	})
	f.setUp(u, f.session(u, tn.ID(), time.Minute))

	if len(inApp.got) != 1 {
		t.Fatalf("notices: %d, want one, to the other owner", len(inApp.got))
	}
	n := inApp.got[0]
	if n.Message == nil || n.Message.Code != "mfa.company_setup" || n.TenantID != tn.ID() ||
		n.AudienceID == nil || *n.AudienceID != other.ID() {
		t.Fatalf("notice: %+v", n)
	}
}

// Phone and recovery codes both lost: the platform console's reset turns the
// authenticator off, and the owner sets one up again.
func TestConsoleReset_CompanyAccountThatLostBoth(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	if err := f.svc.ResetUserMFAByConsole(f.ctx, u.ID(), "203.0.113.9"); !errors.Is(err, ErrMFANotSupported) {
		t.Fatalf("company account without an authenticator: %v", err)
	}
	s := f.session(u, tn.ID(), time.Minute)
	f.setUp(u, s)

	if err := f.svc.ResetUserMFAByConsole(f.ctx, u.ID(), "203.0.113.9"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	for name, q := range map[string]string{
		"authenticator":  `SELECT COUNT(*) FROM user_mfa WHERE user_id = $1`,
		"recovery codes": `SELECT COUNT(*) FROM user_mfa_recovery_codes WHERE user_id = $1`,
		"organizations":  `SELECT COUNT(*) FROM user_mfa_organizations WHERE user_id = $1`,
		"sessions":       `SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND status = 'active'`,
	} {
		if n := f.count(q, u.ID().String()); n != 0 {
			t.Errorf("%s left after the reset: %d", name, n)
		}
	}
	f.setUp(u, f.session(u, tn.ID(), time.Minute))
	if got := f.factor(u); !got.CountsIn(tn.ID()) || got.AccountWide() {
		t.Fatalf("set up again: %+v", got)
	}
}

// The right password, or the right setup code, never clears the wrong
// authenticator codes: five of those pause every check of the person, however
// often the other proof was right in between.
func TestOwnChecks_RightFirstProofKeepsWrongCodes_DB(t *testing.T) {
	five := func(t *testing.T, f *companyFixture, try func() error) {
		t.Helper()
		f.svc.config.MaxLoginAttempts, f.svc.config.LockoutDuration = 5, 15*time.Minute
		for i := range 5 {
			if err := try(); !errors.Is(err, ErrMFACodeInvalid) {
				t.Fatalf("wrong code %d: %v", i+1, err)
			}
		}
		var locked *AccountLockedError
		if err := try(); !errors.As(err, &locked) {
			t.Fatalf("sixth try: %v, want paused", err)
		}
	}
	t.Run("password", func(t *testing.T) {
		f := newCompanyFixture(t)
		u := f.companyUser()
		tn := f.org(u, tenantdom.RoleOwner, true)
		f.setUp(u, f.session(u, tn.ID(), time.Minute))
		f.givePassword(u)
		five(t, f, func() error {
			_, err := f.svc.BeginMFAReplacement(f.ctx, u.ID().String(), reviewPassword, "000000-nope", "")
			return err
		})
	})
	t.Run("setup code", func(t *testing.T) {
		f := newCompanyFixture(t)
		u := f.companyUser()
		tn := f.org(u, tenantdom.RoleOwner, true)
		f.setUp(u, f.session(u, tn.ID(), time.Minute))
		s := f.session(u, tn.ID(), time.Minute)
		code, err := f.send(u, s)
		if err != nil {
			t.Fatal(err)
		}
		five(t, f, func() error {
			_, err := f.svc.ReplaceMFAForSession(f.ctx, f.actx(u, s), u.ID().String(), "", SetupProof{EmailCode: code}, "000000-nope", "")
			return err
		})
	})
}
