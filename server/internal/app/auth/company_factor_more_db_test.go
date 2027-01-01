package auth

import (
	"errors"
	"fmt"
	"testing"
	"time"

	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// A provider that states no recent authentication does not open the emailed
// code. Google states none, so there a new sign-in itself counts.
func TestOwnerSetsUpCode_ProviderDoesNotConfirm(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)

	s := f.session(u, tn.ID(), time.Minute)
	f.exec(`UPDATE sessions SET step_up_at = NULL WHERE id = $1`, s.ID().String())
	// Signing in again would not help, so it is not asked for.
	_, err := f.send(u, s)
	var need *SetupCodeNeededError
	if !errors.As(err, &need) || need.Reason != SetupReasonNotConfirmed || len(f.mail.codes) != 0 {
		t.Fatalf("new sign-in without a confirmation: %v", err)
	}
	f.exec(`UPDATE sessions SET created_at = NOW() - interval '11 minutes' WHERE id = $1`, s.ID().String())
	if _, err := f.send(u, s); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("old sign-in without a confirmation: %v, want ErrReauthRequired", err)
	}

	google := func(age time.Duration) *sessiondom.Session {
		g := f.session(u, tn.ID(), time.Minute)
		f.exec(`UPDATE sessions SET step_up_at = NULL, idp_issuer = $2, created_at = NOW() - make_interval(secs => $3) WHERE id = $1`,
			g.ID().String(), "https://accounts.google.com", age.Seconds())
		return g
	}
	if _, err := f.send(u, google(9*time.Minute)); err != nil {
		t.Fatalf("new Google sign-in: %v", err)
	}
	if _, err := f.send(u, google(11*time.Minute)); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("old Google sign-in: %v, want ErrReauthRequired", err)
	}
}

func TestOwnerSetsUpCode_NeedsASessionAndNoOwnSignIn(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	s := f.session(u, tn.ID(), time.Minute)

	// An API key carries no session.
	if _, err := f.svc.RequestSetupEmailCode(f.ctx, f.actx(u, s), u.ID().String(), ""); !errors.Is(err, ErrMFANotSupported) {
		t.Fatalf("no session: %v", err)
	}
	other := f.companyUser()
	theirs := f.session(other, f.org(other, tenantdom.RoleOwner, true).ID(), time.Minute)
	if _, err := f.send(u, theirs); !errors.Is(err, ErrMFANotSupported) {
		t.Fatalf("another person's session: %v", err)
	}
	f.exec(`UPDATE users SET password_hash = 'x' WHERE id = $1`, u.ID().String())
	if _, err := f.send(u, s); !errors.Is(err, ErrMFANotSupported) {
		t.Fatalf("account with a password: %v", err)
	}
}

func TestEmailCode_AddressNeverTyped(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	s := f.session(u, f.org(u, tenantdom.RoleOwner, true).ID(), time.Minute)
	if _, err := f.send(u, s); err != nil {
		t.Fatal(err)
	}
	if len(f.mail.to) != 1 || f.mail.to[0] != u.Email() {
		t.Fatalf("mailed %v, want only the account's own address", f.mail.to)
	}
	f.svc.SetLapsedDomainChecker(lapsedDomain("example.test"))
	_, err := f.send(u, s)
	var need *SetupCodeNeededError
	if !errors.As(err, &need) || need.Reason != SetupReasonAddress || len(f.mail.to) != 1 {
		t.Fatalf("lapsed domain: %v, mails %d", err, len(f.mail.to))
	}
}

func TestMFAStatus_CompanySession(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	s := f.session(u, tn.ID(), time.Minute)
	status := func(u *userdom.User, sess *sessiondom.Session) *MFAStatus {
		t.Helper()
		st, err := f.svc.GetMFAStatusForSession(f.ctx, u.ID().String(), sess.ID().String())
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := status(u, s); !st.Supported || !st.CompanySetup || st.Enabled {
		t.Fatalf("owner before setup: %+v", st)
	}
	m := f.companyUser()
	ms := f.session(m, f.org(m, tenantdom.RoleMember, true).ID(), time.Minute)
	if st := status(m, ms); st.Supported || st.CompanySetup {
		t.Fatalf("member: %+v", st)
	}
	f.setUp(u, s)
	if st := status(u, s); !st.Supported || !st.Enabled || st.CanTurnOff {
		t.Fatalf("after setup: %+v", st)
	}
}

// A lost phone: the emailed code takes the password's place, and one recovery
// code the old authenticator's.
func TestNewPhone_CompanyAccount(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	tn := f.org(u, tenantdom.RoleOwner, true)
	_, recovery := f.setUp(u, f.session(u, tn.ID(), time.Minute))
	before := f.factor(u)

	s := f.session(u, tn.ID(), time.Minute)
	replace := func(p SetupProof, code string) (*MFASetup, error) {
		return f.svc.ReplaceMFAForSession(f.ctx, f.actx(u, s), u.ID().String(), "", p, code, "")
	}
	if _, err := replace(SetupProof{}, recovery[0]); err == nil {
		t.Fatal("replacement without the emailed code")
	}
	code, err := f.send(u, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replace(SetupProof{EmailCode: code}, "000000-nope"); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("wrong recovery code: %v", err)
	}
	f.unlock(u)
	setup, err := replace(SetupProof{EmailCode: code}, recovery[0])
	if err != nil {
		t.Fatalf("replace: %v", err)
	}
	fresh, err := f.svc.ConfirmReplaceMFAForSession(f.ctx, f.actx(u, s), u.ID().String(), setup.SetupToken, f.totpNow(u, setup.Secret))
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	after := f.factor(u)
	if len(fresh) != 10 || after.SecretEncrypted == before.SecretEncrypted || !after.CountsIn(tn.ID()) || after.AccountWide() {
		t.Fatalf("after: %d codes, %+v", len(fresh), after)
	}
}

// Outside the organizations it counts in, an authenticator set up from a
// company sign-in is no authenticator: every organization rule answers as for
// an account without one.
func TestCompanyFactor_ElsewhereIsAsNone(t *testing.T) {
	f := newCompanyFixture(t)
	account := func(withFactor bool) (*userdom.User, *tenantdom.Tenant, *tenantdom.Tenant) {
		u := f.companyUser()
		a := f.org(u, tenantdom.RoleOwner, true)
		b := f.org(u, tenantdom.RoleOwner, true)
		if withFactor {
			f.setUp(u, f.session(u, a.ID(), time.Minute))
		}
		return u, a, b
	}
	answers := func(u *userdom.User, a, b *tenantdom.Tenant) map[string]string {
		t.Helper()
		fed := f.session(u, a.ID(), time.Minute)
		pwd := f.session(u, a.ID(), time.Minute)
		f.exec(`UPDATE sessions SET auth_method = 'password', idp_tenant_id = NULL, idp_issuer = NULL,
			own_factor_at = NOW(), second_step_limited = TRUE WHERE id = $1`, pwd.ID().String())
		pwd, err := f.svc.sessionRepo.GetByID(f.ctx, pwd.ID())
		if err != nil {
			t.Fatal(err)
		}
		uid, tid := u.ID(), b.ID().String()
		out := map[string]string{}
		put := func(name string, v any, err error) { out[name] = fmt.Sprint(v, " ", err) }
		for kind, sess := range map[string]*sessiondom.Session{"company sign-in": fed, "password": pwd} {
			put(kind+": organization requires two-factor", "", f.svc.enforceMFAPolicy(f.ctx, sess, uid, tid))
			v, err := f.svc.secondFactorProven(f.ctx, sess, uid, tid)
			put(kind+": second factor proven", v, err)
			v, err = f.svc.ownFactorProvenInPlace(f.ctx, sess, uid, tid)
			put(kind+": own factor proven in place", v, err)
		}
		v, err := f.svc.hasOwnSignIn(f.ctx, uid, b.ID())
		put("identity provider binding", v, err)
		v, err = f.svc.OwnSignInRequired(f.ctx, uid.String(), fed.ID().String())
		put("own sign-in required", v, err)
		v, err = f.svc.TwoStepEnabled(f.ctx, uid)
		put("promotion to the console", v, err)
		m, err := f.svc.StepUpMethodFor(f.ctx, uid.String(), tid)
		put("step-up method in the organization", m, err)
		m, err = f.svc.StepUpMethodFor(f.ctx, uid.String(), "")
		put("step-up method outside any organization", m, err)
		put("fresh code in the organization", "", f.svc.VerifyFreshTOTP(f.ctx, uid.String(), tid, "000000"))
		put("fresh code outside any organization", "", f.svc.VerifyFreshTOTP(f.ctx, uid.String(), "", "000000"))
		return out
	}

	u1, a1, b1 := account(false)
	none := answers(u1, a1, b1)
	u2, a2, b2 := account(true)
	elsewhere := answers(u2, a2, b2)
	for name, want := range none {
		if got := elsewhere[name]; got != want {
			t.Errorf("%s: %q with an authenticator that counts elsewhere, %q with none", name, got, want)
		}
	}

	// The one stated difference: acts on the account are refused.
	if err := f.svc.accountActsAllowed(f.ctx, u1.ID(), shared.NewID().String()); err != nil {
		t.Errorf("no authenticator: %v", err)
	}
	if err := f.svc.accountActsAllowed(f.ctx, u2.ID(), f.session(u2, a2.ID(), time.Minute).ID().String()); !errors.Is(err, ErrFactorCountsElsewhere) {
		t.Errorf("authenticator that counts elsewhere: %v", err)
	}
}
