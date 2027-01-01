package auth

// A step-up stands where it was made: for an account whose authenticator
// counts only in some organizations, one made elsewhere (with the password)
// must not open the window where the code is asked for.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// proofAt is the session's latest proof as an action of org reads it ("" is
// an act on the account itself).
func (f *companyFixture) proofAt(s *sessiondom.Session, org string) time.Time {
	f.t.Helper()
	at, err := f.svc.RecentAuthAt(f.ctx, s.UserID().String(), s.ID().String(), org)
	if err != nil {
		f.t.Fatal(err)
	}
	return at
}

func (f *companyFixture) spend(s *sessiondom.Session, org string) bool {
	f.t.Helper()
	ok, err := f.svc.SpendRecentAuth(f.ctx, s.UserID().String(), s.ID().String(), org, time.Now().Add(-time.Minute))
	if err != nil {
		f.t.Fatal(err)
	}
	return ok
}

func (f *companyFixture) stepUpIn(u *userdom.User, s *sessiondom.Session, org string, p StepUpProof) {
	f.t.Helper()
	actx := f.actx(u, s)
	actx.TenantID = org
	if _, err := f.svc.StepUp(f.ctx, actx, u.ID().String(), s.ID().String(), p); err != nil {
		f.t.Fatalf("step up in %q: %v", org, err)
	}
}

func (f *companyFixture) age(s *sessiondom.Session) {
	f.t.Helper()
	f.exec(`UPDATE sessions SET created_at = NOW() - INTERVAL '2 hours', step_up_at = NULL, step_up_spent_at = NULL WHERE id = $1`, s.ID().String())
}

// open: a window rule, an every-time rule or a whole-session rule of org
// would admit the session.
func (f *companyFixture) assertProof(t *testing.T, s *sessiondom.Session, org string, open bool) {
	t.Helper()
	at := f.proofAt(s, org)
	if got := time.Since(at) <= StepUpWindow; got != open {
		t.Errorf("%q window: open %v, want %v", org, got, open)
	}
	if !open && at.Unix() > 0 && time.Since(at) < time.Hour {
		t.Errorf("%q whole session: a proof of %v is read", org, at)
	}
	if got := f.spend(s, org); got != open {
		t.Errorf("%q every time: %v, want %v", org, got, open)
	}
}

// limitedWithPassword is an owner of A whose authenticator counts in A only,
// with a password of their own, and a member of B.
func limitedWithPassword(t *testing.T) (f *companyFixture, u *userdom.User, a, b *tenantdom.Tenant, secret string) {
	f = newCompanyFixture(t)
	u = f.companyUser()
	a = f.org(u, tenantdom.RoleOwner, true)
	secret, _ = f.setUp(u, f.session(u, a.ID(), time.Minute))
	f.givePassword(u)
	b = f.org(u, tenantdom.RoleMember, false)
	return f, u, a, b, secret
}

func TestStepUpElsewhere_DoesNotOpenWhereTheCodeIsAsked(t *testing.T) {
	for name, account := range map[string]bool{"made in another organization": false, "made for the account only": true} {
		t.Run(name, func(t *testing.T) {
			f, u, a, b, secret := limitedWithPassword(t)
			s := f.signIn(u, secret)
			f.age(s)
			org := b.ID().String()
			if account {
				org = ""
			}
			f.stepUpIn(u, s, org, StepUpProof{Password: reviewPassword})
			f.assertProof(t, s, a.ID().String(), false)
			f.assertProof(t, s, org, true)
		})
	}
}

func TestStepUpElsewhere_WholeSessionRule(t *testing.T) {
	f, u, a, b, _ := limitedWithPassword(t)
	s := f.session(u, f.org(u, tenantdom.RoleMember, false).ID(), 2*time.Hour)
	f.age(s)
	f.stepUpIn(u, s, b.ID().String(), StepUpProof{Password: reviewPassword})
	if at := f.proofAt(s, a.ID().String()); at.Unix() > 0 {
		t.Fatalf("a proof of %v counts in the organization of the code", at)
	}
}

func TestStepUpElsewhere_CodeDoesNotStandInElsewhere(t *testing.T) {
	f, u, a, b, secret := limitedWithPassword(t)
	s := f.signIn(u, secret)
	f.age(s)
	f.stepUpIn(u, s, a.ID().String(), StepUpProof{TOTP: f.totpNow(u, secret)})
	f.assertProof(t, s, b.ID().String(), false)
	f.assertProof(t, s, a.ID().String(), true)
}

// The account turns account-wide while a step-up stands: it keeps to where it
// was made.
func TestStepUpElsewhere_StampOutlivesTheLimit(t *testing.T) {
	f, u, a, b, secret := limitedWithPassword(t)
	s := f.signIn(u, secret)
	f.age(s)
	f.stepUpIn(u, s, b.ID().String(), StepUpProof{Password: reviewPassword})
	f.exec(`UPDATE user_mfa SET organization_only = FALSE WHERE user_id = $1`, u.ID().String())
	f.assertProof(t, s, a.ID().String(), false)
}

// A proof recorded before the limited authenticator existed does not count
// for it.
func TestStepUpElsewhere_ProofFromBeforeTheSetUp(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	a := f.org(u, tenantdom.RoleOwner, true)
	c := f.org(u, tenantdom.RoleMember, false)
	// Proved seconds ago, so an every-time rule would take the proof.
	other := f.session(u, c.ID(), 10*time.Second)
	f.setUp(u, f.session(u, a.ID(), time.Minute))
	// The set-up ends the other sessions; one that survived it must still not
	// carry its proof into the organization of the code.
	f.exec(`UPDATE sessions SET status = 'active' WHERE id = $1`, other.ID().String())
	f.assertProof(t, other, a.ID().String(), false)
	f.assertProof(t, other, c.ID().String(), true)
}

func TestStepUpElsewhere_AccountWideIsUnchanged(t *testing.T) {
	f, u, a, b, secret := limitedWithPassword(t)
	f.exec(`UPDATE user_mfa SET organization_only = FALSE WHERE user_id = $1`, u.ID().String())
	s := f.signIn(u, secret)
	f.age(s)
	f.stepUpIn(u, s, b.ID().String(), StepUpProof{TOTP: f.totpNow(u, secret)})
	f.assertProof(t, s, a.ID().String(), true)
}

// An old time stated by the provider: signing in again works. No time stated:
// it does not.
func TestOwnerSetsUpCode_OldStatedTimeAsksToSignInAgain(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	s := f.session(u, f.org(u, tenantdom.RoleOwner, true).ID(), time.Minute)
	f.exec(`UPDATE sessions SET step_up_at = NULL WHERE id = $1`, s.ID().String())
	sso := &SSOService{sessionRepo: f.svc.sessionRepo, logger: logger.NewNop()}
	sso.stampProviderAuthentication(context.Background(), s, time.Now().Add(-3*time.Hour))
	if _, err := f.send(u, s); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("old stated time: %v, want sign in again", err)
	}
}

// A mail that failed stays counted for the day.
func TestEmailCode_UndeliveredCountsForTheDay(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	s := f.session(u, f.org(u, tenantdom.RoleOwner, true).ID(), time.Minute)
	f.mail.fail = true
	for i := range mfa.ProofMailPerDay {
		if _, err := f.send(u, s); needs(t, err) != SetupReasonNoMail {
			t.Fatalf("try %d: %v", i+1, err)
		}
	}
	if _, err := f.send(u, s); !errors.Is(err, mfa.ErrProofCodeLimit) {
		t.Fatalf("after %d failed mails: %v", mfa.ProofMailPerDay, err)
	}
}

// confirmAtProvider is a sign-in at the session's own provider, ago old.
func (f *companyFixture) confirmAtProvider(s *sessiondom.Session, ago time.Duration) {
	f.t.Helper()
	sso := &SSOService{sessionRepo: f.svc.sessionRepo, logger: logger.NewNop()}
	sso.stampProviderAuthentication(f.ctx, s, time.Now().Add(-ago))
}

// companyOwnerAndMember is an owner of A without a password, whose
// authenticator counts in A only, a member of B, on a session of A's
// provider with no proof yet.
func companyOwnerAndMember(t *testing.T) (f *companyFixture, u *userdom.User, a, b *tenantdom.Tenant, s *sessiondom.Session, secret string) {
	f = newCompanyFixture(t)
	u = f.companyUser()
	a = f.org(u, tenantdom.RoleOwner, true)
	secret, _ = f.setUp(u, f.session(u, a.ID(), time.Minute))
	b = f.org(u, tenantdom.RoleMember, false)
	s = f.session(u, a.ID(), time.Minute)
	f.age(s)
	return f, u, a, b, s, secret
}

// Where the code does not count and there is no password, signing in again is
// all that is asked, so it has to work.
func TestStepUpElsewhere_ProviderSignInServesWithoutPassword(t *testing.T) {
	for name, account := range map[string]bool{"in the other organization": false, "for the account": true} {
		t.Run(name, func(t *testing.T) {
			f, _, _, b, s, _ := companyOwnerAndMember(t)
			f.confirmAtProvider(s, 10*time.Second)
			org := b.ID().String()
			if account {
				org = ""
			}
			f.assertProof(t, s, org, true)
			if f.spend(s, org) {
				t.Error("one sign-in was spent twice")
			}
		})
	}
}

func TestStepUpElsewhere_OldProviderSignInDoesNotServe(t *testing.T) {
	f, _, _, b, s, _ := companyOwnerAndMember(t)
	f.confirmAtProvider(s, time.Hour)
	f.assertProof(t, s, b.ID().String(), false)
}

func TestStepUpElsewhere_ProviderSignInNotWhereTheCodeCounts(t *testing.T) {
	f, u, _, b, s, _ := companyOwnerAndMember(t)
	f.exec(`INSERT INTO user_mfa_organizations (user_id, tenant_id) VALUES ($1, $2)`, u.ID().String(), b.ID().String())
	f.confirmAtProvider(s, 10*time.Second)
	f.assertProof(t, s, b.ID().String(), false)
	f.assertProof(t, s, "", false)
}

func TestStepUpElsewhere_ProviderSignInNotWithAPassword(t *testing.T) {
	f, u, _, b, s, _ := companyOwnerAndMember(t)
	f.givePassword(u)
	f.confirmAtProvider(s, 10*time.Second)
	f.assertProof(t, s, b.ID().String(), false)
	f.assertProof(t, s, "", false)
}

// A typed code of A is not a sign-in: it does not serve in B, also when it
// replaces one.
func TestStepUpElsewhere_TypedCodeDoesNotServeWithoutPassword(t *testing.T) {
	f, u, a, b, s, secret := companyOwnerAndMember(t)
	f.confirmAtProvider(s, 10*time.Second)
	f.stepUpIn(u, s, a.ID().String(), StepUpProof{TOTP: f.totpNow(u, secret)})
	f.assertProof(t, s, b.ID().String(), false)
	f.assertProof(t, s, "", false)
}

// A proof of which it is not known how it was made is not a sign-in.
func TestStepUpElsewhere_UnknownProofDoesNotServe(t *testing.T) {
	f, _, a, b, s, _ := companyOwnerAndMember(t)
	f.exec(`UPDATE sessions SET step_up_at = NOW(), step_up_tenant_id = $2 WHERE id = $1`, s.ID().String(), a.ID().String())
	f.assertProof(t, s, b.ID().String(), false)
}

// typeOwnFactor is the second step a provider session takes in place: it ends
// s and returns the session that follows it.
func (f *companyFixture) typeOwnFactor(u *userdom.User, s *sessiondom.Session) *sessiondom.Session {
	f.t.Helper()
	from, err := f.svc.sessionRepo.GetByID(f.ctx, s.ID())
	if err != nil {
		f.t.Fatal(err)
	}
	res, err := f.svc.continueWithOwnFactor(f.ctx, u, from, "totp", "203.0.113.5", "test", true)
	if err != nil {
		f.t.Fatal(err)
	}
	id, err := shared.IDFromString(res.SessionID)
	if err != nil {
		f.t.Fatal(err)
	}
	next, err := f.svc.sessionRepo.GetByID(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return next
}

// A web client opens the provider's organization first, where the code is
// typed: the sign-in just made must still serve in the other organization.
func TestStepUpElsewhere_ProviderSignInKeptThroughTheCodeStep(t *testing.T) {
	f, u, _, b, s, _ := companyOwnerAndMember(t)
	f.confirmAtProvider(s, 10*time.Second)
	next := f.typeOwnFactor(u, s)
	f.assertProof(t, next, b.ID().String(), true)
	if f.spend(next, b.ID().String()) {
		t.Error("one sign-in was spent twice")
	}
}

func TestStepUpElsewhere_SpentSignInStaysSpentAfterTheCodeStep(t *testing.T) {
	f, u, _, b, s, _ := companyOwnerAndMember(t)
	f.confirmAtProvider(s, 10*time.Second)
	if !f.spend(s, b.ID().String()) {
		t.Fatal("a fresh sign-in was not accepted")
	}
	next := f.typeOwnFactor(u, s)
	if time.Since(f.proofAt(next, b.ID().String())) > StepUpWindow {
		t.Error("the window closed at the code step")
	}
	if f.spend(next, b.ID().String()) {
		t.Error("a spent sign-in was spent again")
	}
}

func TestStepUpElsewhere_CodeStepDoesNotRefreshAnOldSignIn(t *testing.T) {
	f, u, _, b, s, _ := companyOwnerAndMember(t)
	f.confirmAtProvider(s, 10*time.Second)
	f.exec(`UPDATE sessions SET step_up_at = NOW() - INTERVAL '20 minutes' WHERE id = $1`, s.ID().String())
	before := f.proofAt(s, b.ID().String())
	next := f.typeOwnFactor(u, s)
	at := f.proofAt(next, b.ID().String())
	if !at.Equal(before) || time.Since(at) <= StepUpWindow {
		t.Errorf("the sign-in is read at %v after the code step, was %v", at, before)
	}
	if f.spend(next, b.ID().String()) {
		t.Error("an old sign-in was accepted")
	}
}

// Only the sign-in at the session's own provider, for an account without a
// password, goes on to the next session. The typed code stamps nothing.
func TestStepUpElsewhere_CodeStepCarriesNothingElse(t *testing.T) {
	type prepare func(f *companyFixture, u *userdom.User, a *tenantdom.Tenant, s *sessiondom.Session, secret string)
	cases := map[string]prepare{
		"no proof": func(*companyFixture, *userdom.User, *tenantdom.Tenant, *sessiondom.Session, string) {},
		"password account": func(f *companyFixture, u *userdom.User, _ *tenantdom.Tenant, s *sessiondom.Session, _ string) {
			f.givePassword(u)
			f.confirmAtProvider(s, 10*time.Second)
		},
		"stamp of no organization": func(f *companyFixture, _ *userdom.User, _ *tenantdom.Tenant, s *sessiondom.Session, _ string) {
			f.confirmAtProvider(s, 10*time.Second)
			f.exec(`UPDATE sessions SET step_up_tenant_id = NULL WHERE id = $1`, s.ID().String())
		},
		"typed code": func(f *companyFixture, u *userdom.User, a *tenantdom.Tenant, s *sessiondom.Session, secret string) {
			f.stepUpIn(u, s, a.ID().String(), StepUpProof{TOTP: f.totpNow(u, secret)})
		},
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			f, u, a, _, s, secret := companyOwnerAndMember(t)
			p(f, u, a, s, secret)
			next := f.typeOwnFactor(u, s)
			if n := f.count(`SELECT COUNT(*) FROM sessions WHERE id = $1 AND step_up_at IS NULL
				AND step_up_tenant_id IS NULL AND step_up_by_provider IS NULL AND step_up_spent_at IS NULL`, next.ID().String()); n != 1 {
				t.Error("the next session holds a proof")
			}
		})
	}
}

// The proof moves to the next session: the ended one keeps none, and a second
// code step that loaded it before it ended is refused.
func TestStepUpElsewhere_ProviderSignInGoesToOneSessionOnly(t *testing.T) {
	f, u, _, b, s, _ := companyOwnerAndMember(t)
	f.confirmAtProvider(s, 10*time.Second)
	from, err := f.svc.sessionRepo.GetByID(f.ctx, s.ID())
	if err != nil {
		t.Fatal(err)
	}
	stale := *from
	step := func(from *sessiondom.Session) *sessiondom.Session {
		t.Helper()
		res, err := f.svc.continueWithOwnFactor(f.ctx, u, from, "totp", "203.0.113.5", "test", true)
		if err != nil {
			t.Fatal(err)
		}
		id, err := shared.IDFromString(res.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		next, err := f.svc.sessionRepo.GetByID(f.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	// Read before the second step: the fixture keeps one session, so the next
	// sign-in ends this one.
	first := step(from)
	f.assertProof(t, first, b.ID().String(), true)
	res, err := f.svc.continueWithOwnFactor(f.ctx, u, &stale, "totp", "203.0.113.5", "test", true)
	if !errors.Is(err, ErrMFAChallengeInvalid) {
		t.Fatalf("second code step: %+v %v, want ErrMFAChallengeInvalid", res, err)
	}

	holds := func(id shared.ID) bool {
		return f.count(`SELECT COUNT(*) FROM sessions WHERE id = $1 AND step_up_at IS NOT NULL`, id.String()) == 1
	}
	if holds(s.ID()) {
		t.Error("the ended session still holds the proof")
	}
	if !holds(first.ID()) {
		t.Error("the next session lost the proof")
	}
	if n := f.count(`SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND status = 'active'`, u.ID().String()); n != 1 {
		t.Errorf("%d live sessions, want the one", n)
	}
}
