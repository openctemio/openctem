package auth

import (
	"errors"
	"testing"
	"time"

	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Every route that asks for the authenticator refuses one that does not count
// where the request is made. Each row calls what the route's handler calls,
// with a code that is right. Making new recovery codes is not here: they count
// where their authenticator does.
func TestCompanyFactor_RoutesRefuseOneThatDoesNotCount(t *testing.T) {
	f := newCompanyFixture(t)
	u := f.companyUser()
	here := f.org(u, tenantdom.RoleOwner, false)
	there := f.org(u, tenantdom.RoleOwner, false)
	secret, _ := f.setUp(u, f.session(u, here.ID(), time.Minute))
	uid := u.ID().String()
	code := func() string { f.unlock(u); return f.totpNow(u, secret) }

	// In the other organization, signed in through its company sign-in.
	other := f.session(u, there.ID(), time.Minute)
	actx := f.actx(u, other)
	actx.TenantID = there.ID().String()
	sid := other.ID().String()
	rows := []struct {
		route string
		want  error
		call  func() error
	}{
		{"POST /api/v1/auth/step-up", ErrStepUpUnavailable, func() error {
			_, err := f.svc.StepUp(f.ctx, actx, uid, sid, StepUpProof{TOTP: code()})
			return err
		}},
		{"a route that takes a code of its own", ErrTOTPNotEnrolled, func() error {
			return f.svc.VerifyFreshTOTP(f.ctx, uid, there.ID().String(), code())
		}},
		{"a console route that takes a code of its own", ErrTOTPNotEnrolled, func() error {
			return f.svc.VerifyFreshTOTP(f.ctx, uid, "", code())
		}},
		{"POST /api/v1/me/2fa/replacement/start", ErrFactorCountsElsewhere, func() error {
			_, err := f.svc.BeginMFAReplacementWithProof(f.ctx, actx, uid, sid, SetupProof{}, code(), "")
			return err
		}},
	}
	for _, r := range rows {
		if err := r.call(); !errors.Is(err, r.want) {
			t.Errorf("%s: %v, want %v", r.route, err, r.want)
		}
	}

	// The acts on the account, after a password was set and used to sign in.
	const pw = "Company-factor-pw-2"
	hash, err := f.svc.passwordHasher.Hash(pw)
	if err != nil {
		t.Fatal(err)
	}
	// While an organization requires two-factor, turning it off is refused for
	// that reason first; neither of these does here.
	f.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{security,mfa_required_for_admins}', 'false')
		WHERE id IN ($1, $2)`, here.ID().String(), there.ID().String())
	f.exec(`UPDATE users SET password_hash = $2, auth_provider = 'local', email_verified = TRUE WHERE id = $1`, uid, hash)
	login, err := f.svc.Login(f.ctx, LoginInput{Email: u.Email(), Password: pw, IPAddress: "203.0.113.5", UserAgent: "test"})
	if err != nil || login.MFAChallenge == nil {
		t.Fatalf("login: %+v %v", login, err)
	}
	done, err := f.svc.VerifyMFALogin(f.ctx, VerifyMFAInput{Token: login.MFAChallenge.Token, Code: code(), IPAddress: "203.0.113.5", UserAgent: "test"})
	if err != nil {
		t.Fatal(err)
	}
	mine := actx
	mine.SessionID = done.SessionID
	account := []struct {
		route string
		call  func() error
	}{
		{"POST /api/v1/users/me/change-password", func() error {
			return f.svc.ChangePassword(f.ctx, uid, ChangePasswordInput{CurrentPassword: pw, NewPassword: "Company-factor-pw-3", CurrentSessionID: done.SessionID})
		}},
		{"POST /api/v1/users/me/2fa/disable", func() error {
			return f.svc.DisableMFA(f.ctx, mine, uid, pw, code())
		}},
		{"POST /api/v1/me/sign-in-method-links/{provider}/start", func() error {
			_, err := f.svc.VerifyLinkProof(f.ctx, mine, uid, done.SessionID, StepUpProof{TOTP: code()}, LinkProofLinkStart)
			return err
		}},
		{"DELETE /api/v1/me/sign-in-methods/{id}", func() error {
			_, err := f.svc.VerifyLinkProof(f.ctx, mine, uid, done.SessionID, StepUpProof{TOTP: code()}, LinkProofUnlink)
			return err
		}},
	}
	for _, r := range account {
		if err := r.call(); !errors.Is(err, ErrFactorCountsElsewhere) {
			t.Errorf("%s: %v, want %v", r.route, err, ErrFactorCountsElsewhere)
		}
	}
}
