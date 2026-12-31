package unit

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/user"
)

// A member an organization asks for a second factor (a personal address, or an
// administrator from outside) who signs in through the organization's own
// identity provider, which says nothing about a second factor: the account's
// own authenticator proves it in place. The session stays a session of that
// provider.
type ssoFactorFixture struct {
	*mfaHarness
	org, other *tenant.Tenant
	uid        shared.ID
	secret     string
	recovery   []string
	rt, sid    string
}

type ssoFactorCase struct {
	role     tenant.Role
	personal bool // a personal address under "allowed with two-factor"
	factor   bool // the account has its own authenticator
	password bool // the account has a password
	evidence bool // the provider proved a second factor
}

func newSSOFactorFixture(t *testing.T, c ssoFactorCase) *ssoFactorFixture {
	t.Helper()
	const email = "person@gmail.com"
	f := &ssoFactorFixture{mfaHarness: newMFAHarness(t)}
	f.org = newPolicyTenant(t, f.tenants, "own-factor-org", false)
	f.other = newPolicyTenant(t, f.tenants, "own-factor-other", false)
	st := f.org.TypedSettings()
	st.Security.PersonalAccounts = tenant.PersonalAccountsAllowed
	if c.personal {
		st.Security.PersonalAccounts = tenant.PersonalAccountsAllowedWithMFA
	}
	if err := f.org.UpdateSettings(st); err != nil {
		t.Fatal(err)
	}
	f.uid = f.seedUser(t, email)
	if c.factor {
		f.secret, f.recovery = f.enroll(t, f.uid)
		f.forgetLastStep(f.uid)
	}
	f.tenants.userMemberships = memberOf(map[*tenant.Tenant]string{f.org: string(c.role), f.other: "member"})
	for _, tn := range []*tenant.Tenant{f.org, f.other} {
		role := tenant.RoleMember
		if tn == f.org {
			role = c.role
		}
		m, err := tenant.NewMembership(f.uid, tn.ID(), role, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tn == f.org && role != tenant.RoleOwner {
			due := time.Now().Add(24 * time.Hour)
			if err := m.Classify(tenant.Classification{Kind: tenant.MemberKindExternal, Domain: "gmail.com", Personal: true},
				tenant.ExternalAccess{ExpiresAt: &due}, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		f.tenants.memberships = append(f.tenants.memberships, m)
	}

	// The session the organization's provider opened.
	res := f.login2(t, email, c.factor)
	f.rt, f.sid = res.RefreshToken, res.SessionID
	sess := f.sessions.sessions[f.sid]
	federate(sess, session.AuthMethodSSO, f.org.ID())
	sess.SetFederatedBinding("https://idp.example.com", "idp-session", "idp-subject")
	sess.SetMFAEvidence(c.evidence)
	if !c.password {
		old := f.users.users[f.uid.String()]
		now := time.Now().UTC()
		f.users.users[f.uid.String()] = user.Reconstitute(f.uid, nil, old.Email(), old.Name(), "", "",
			user.StatusActive, user.Preferences{}, nil, now, now, user.AuthProviderOIDC, nil, true, nil, nil, nil, nil, 0, nil)
	}
	return f
}

// login2 signs in with the password, and the code when a factor is on.
func (f *ssoFactorFixture) login2(t *testing.T, email string, factor bool) *auth.LoginResult {
	t.Helper()
	// Without a factor the organization would ask to enroll first: sign in
	// while the person belongs to none.
	ms := f.tenants.userMemberships
	f.tenants.userMemberships = nil
	defer func() { f.tenants.userMemberships = ms }()
	res := f.login(t, email)
	if !factor {
		return res
	}
	out, err := f.svc.VerifyMFALogin(context.Background(), auth.VerifyMFAInput{Token: res.MFAChallenge.Token, Code: currentCode(t, f.secret)})
	if err != nil {
		t.Fatalf("second step: %v", err)
	}
	f.forgetLastStep(f.uid)
	return out
}

func (f *ssoFactorFixture) exchange(rt string, tn *tenant.Tenant) (string, error) {
	out, err := f.svc.ExchangeToken(context.Background(), auth.ExchangeTokenInput{RefreshToken: rt, TenantID: tn.ID().String()})
	if err != nil {
		return "", err
	}
	return out.RefreshToken, nil
}

// prove takes the in-place step with a code and returns the new session.
func (f *ssoFactorFixture) prove(t *testing.T, in auth.VerifyMFAInput) *auth.LoginResult {
	t.Helper()
	info, err := f.svc.SessionMFAChallenge(context.Background(), f.rt, "203.0.113.7", "ua")
	if err != nil {
		t.Fatalf("the in-place step must start: %v", err)
	}
	if string(info.Purpose) != "verify" {
		t.Fatalf("purpose %q, want verify", info.Purpose)
	}
	in.Token = info.Token
	res, err := f.svc.VerifyMFALogin(context.Background(), in)
	if err != nil {
		t.Fatalf("the code must be accepted: %v", err)
	}
	return res
}

func TestSSOOwnFactor_OpensTheOrganizationInPlace(t *testing.T) {
	for name, c := range map[string]ssoFactorCase{
		"personal member":          {role: tenant.RoleViewer, personal: true, factor: true, password: true},
		"administrator of outside": {role: tenant.RoleAdmin, factor: true, password: true},
		"personal, no password":    {role: tenant.RoleViewer, personal: true, factor: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSSOFactorFixture(t, c)
			if _, err := f.exchange(f.rt, f.org); !errors.Is(err, auth.ErrMFAEnrollmentRequired) {
				t.Fatalf("before the code: want ErrMFAEnrollmentRequired, got %v", err)
			}
			before := f.sessions.sessions[f.sid]
			res := f.prove(t, auth.VerifyMFAInput{Code: currentCode(t, f.secret)})

			rt, err := f.exchange(res.RefreshToken, f.org)
			if err != nil {
				t.Fatalf("after the code the organization opens, got %v", err)
			}
			out, err := f.svc.RefreshToken(context.Background(), auth.RefreshTokenInput{RefreshToken: rt, TenantID: f.org.ID().String()})
			if err != nil || out == nil {
				t.Fatalf("a refresh keeps the proof, got %v", err)
			}

			// The same sign-in: provider, organization, session and end.
			now := f.sessions.sessions[res.SessionID]
			if res.SessionID == f.sid || !now.FederatedFor(f.org.ID().String()) || now.AuthMethod() != session.AuthMethodSSO {
				t.Fatalf("want a new session still issued by the organization's provider")
			}
			if now.IDPIssuer() != "https://idp.example.com" || now.IDPSID() != "idp-session" || now.IDPSub() != "idp-subject" {
				t.Fatal("the provider's logout must still find the session")
			}
			if now.MFAEvidence() {
				t.Fatal("the account's own code is not the provider's proof")
			}
			if !now.CreatedAt().Equal(before.CreatedAt()) {
				t.Fatal("the step must not make the sign-in younger")
			}
			if now.ExpiresAt().After(before.ExpiresAt().Add(time.Second)) {
				t.Fatal("the step must not lengthen the sign-in")
			}
			// The session it replaces is over, at once.
			if before.IsActive() || !f.revocations.has(f.sid) {
				t.Fatal("the session before the code must end")
			}
			if _, err := f.exchange(f.rt, f.org); err == nil {
				t.Fatal("its refresh token must end too")
			}
			if !f.audits.has(audit.ActionAuthStepUp) {
				t.Fatal("the proof must be audited")
			}
		})
	}
}

// The owner is never from outside: no rule asks this session for a code.
func TestSSOOwnFactor_OwnerIsNotAsked(t *testing.T) {
	f := newSSOFactorFixture(t, ssoFactorCase{role: tenant.RoleOwner, personal: true, factor: true, password: true})
	if _, err := f.exchange(f.rt, f.org); err != nil {
		t.Fatalf("the owner opens the organization, got %v", err)
	}
}

func TestSSOOwnFactor_ProviderEvidenceNeedsNoCode(t *testing.T) {
	for _, factor := range []bool{true, false} {
		f := newSSOFactorFixture(t, ssoFactorCase{role: tenant.RoleAdmin, personal: true, factor: factor, password: true, evidence: true})
		if _, err := f.exchange(f.rt, f.org); err != nil {
			t.Fatalf("factor=%v: the provider proved it, got %v", factor, err)
		}
	}
}

// The step opens nothing else: another organization still asks for the
// person's own sign-in, and a rule that asks the provider for proof still does.
func TestSSOOwnFactor_CountsForNothingElse(t *testing.T) {
	c := ssoFactorCase{role: tenant.RoleViewer, personal: true, factor: true, password: true}
	t.Run("another organization", func(t *testing.T) {
		f := newSSOFactorFixture(t, c)
		res := f.prove(t, auth.VerifyMFAInput{Code: currentCode(t, f.secret)})
		if _, err := f.exchange(res.RefreshToken, f.other); !errors.Is(err, auth.ErrOwnSignInRequired) {
			t.Fatalf("want ErrOwnSignInRequired, got %v", err)
		}
	})
	t.Run("a rule on the provider's proof", func(t *testing.T) {
		f := newSSOFactorFixture(t, c)
		st := f.org.TypedSettings()
		st.Security.MFARequired, st.Security.SSORequireMFAEvidence = true, true
		if err := f.org.UpdateSettings(st); err != nil {
			t.Fatal(err)
		}
		res := f.prove(t, auth.VerifyMFAInput{Code: currentCode(t, f.secret)})
		if _, err := f.exchange(res.RefreshToken, f.org); !errors.Is(err, auth.ErrSSOMFAEvidenceRequired) {
			t.Fatalf("want ErrSSOMFAEvidenceRequired, got %v", err)
		}
	})
	t.Run("a factor turned off since", func(t *testing.T) {
		f := newSSOFactorFixture(t, c)
		res := f.prove(t, auth.VerifyMFAInput{Code: currentCode(t, f.secret)})
		if err := f.mfa.Disable(context.Background(), f.uid); err != nil {
			t.Fatal(err)
		}
		if _, err := f.exchange(res.RefreshToken, f.org); !errors.Is(err, auth.ErrMFAEnrollmentRequired) {
			t.Fatalf("want ErrMFAEnrollmentRequired, got %v", err)
		}
	})
}

func TestSSOOwnFactor_CodeRules(t *testing.T) {
	c := ssoFactorCase{role: tenant.RoleViewer, personal: true, factor: true, password: true}
	start := func(t *testing.T, f *ssoFactorFixture) string {
		t.Helper()
		info, err := f.svc.SessionMFAChallenge(context.Background(), f.rt, "", "")
		if err != nil {
			t.Fatalf("the in-place step must start: %v", err)
		}
		return info.Token
	}
	verify := func(f *ssoFactorFixture, token, code string) error {
		_, err := f.svc.VerifyMFALogin(context.Background(), auth.VerifyMFAInput{Token: token, Code: code})
		return err
	}
	t.Run("five wrong codes end the step and nothing opens", func(t *testing.T) {
		f := newSSOFactorFixture(t, c)
		token := start(t, f)
		for i := range 5 {
			if err := verify(f, token, wrongCode(currentCode(t, f.secret))); err == nil {
				t.Fatalf("wrong code %d accepted", i+1)
			}
		}
		if err := verify(f, token, currentCode(t, f.secret)); err == nil {
			t.Fatal("the right code after five wrong ones must not open anything")
		}
		if _, err := f.exchange(f.rt, f.org); !errors.Is(err, auth.ErrMFAEnrollmentRequired) {
			t.Fatalf("the organization stays closed, got %v", err)
		}
		if !f.audits.has(audit.ActionAuthMFAFailed) {
			t.Fatal("a wrong code must be audited")
		}
	})
	t.Run("a step is used once", func(t *testing.T) {
		f := newSSOFactorFixture(t, c)
		token := start(t, f)
		if err := verify(f, token, currentCode(t, f.secret)); err != nil {
			t.Fatal(err)
		}
		f.forgetLastStep(f.uid)
		if err := verify(f, token, currentCode(t, f.secret)); !errors.Is(err, auth.ErrMFAChallengeInvalid) {
			t.Fatalf("want ErrMFAChallengeInvalid, got %v", err)
		}
	})
	t.Run("the provider ended the session meanwhile", func(t *testing.T) {
		f := newSSOFactorFixture(t, c)
		token := start(t, f)
		if err := f.sessions.sessions[f.sid].Revoke(); err != nil {
			t.Fatal(err)
		}
		if err := verify(f, token, currentCode(t, f.secret)); !errors.Is(err, auth.ErrMFAChallengeInvalid) {
			t.Fatalf("want ErrMFAChallengeInvalid, got %v", err)
		}
	})
	t.Run("it ended at the very moment", func(t *testing.T) {
		f := newSSOFactorFixture(t, c)
		token := start(t, f)
		before := len(f.sessions.sessions)
		f.sessions.endedMeanwhile = true
		if err := verify(f, token, currentCode(t, f.secret)); !errors.Is(err, auth.ErrMFAChallengeInvalid) {
			t.Fatalf("want ErrMFAChallengeInvalid, got %v", err)
		}
		if len(f.sessions.sessions) != before {
			t.Fatal("no session may open")
		}
	})
	t.Run("at the most sessions the account may have", func(t *testing.T) {
		f := newSSOFactorFixture(t, c)
		f.sessions.countActiveResult = 1000
		f.sessions.oldestSession = f.sessions.sessions[f.sid]
		res := f.prove(t, auth.VerifyMFAInput{Code: currentCode(t, f.secret)})
		if _, err := f.exchange(res.RefreshToken, f.org); err != nil {
			t.Fatalf("the session it continues must not be ended first: %v", err)
		}
	})
	t.Run("a recovery code works too", func(t *testing.T) {
		f := newSSOFactorFixture(t, c)
		res := f.prove(t, auth.VerifyMFAInput{RecoveryCode: f.recovery[0]})
		if _, err := f.exchange(res.RefreshToken, f.org); err != nil {
			t.Fatal(err)
		}
	})
}

// No factor of its own: no code can be asked, and the session cannot set one
// up (the provider could otherwise bind an authenticator to the account).
func TestSSOOwnFactor_WithoutFactorSaysWhatToDo(t *testing.T) {
	f := newSSOFactorFixture(t, ssoFactorCase{role: tenant.RoleViewer, personal: true, password: true})
	if _, err := f.svc.SessionMFAChallenge(context.Background(), f.rt, "", ""); !errors.Is(err, auth.ErrMFAFederatedSession) {
		t.Fatalf("an account with a password signs in with it: want ErrMFAFederatedSession, got %v", err)
	}
	f = newSSOFactorFixture(t, ssoFactorCase{role: tenant.RoleViewer, personal: true})
	if _, err := f.svc.SessionMFAChallenge(context.Background(), f.rt, "", ""); err == nil || errors.Is(err, auth.ErrMFAFederatedSession) {
		t.Fatalf("an account without a password needs another answer, got %v", err)
	}
	if len(f.mfa.challenges) != 0 {
		t.Fatal("no step may start")
	}
}
