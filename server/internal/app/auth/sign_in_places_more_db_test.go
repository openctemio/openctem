package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/totp"
)

// newMFAHarness is the sign-in harness with two-factor wired.
func newMFAHarness(t *testing.T) *lockoutHarness {
	t.Helper()
	h := newLockoutHarness(t)
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	h.svc.SetMFA(postgres.NewUserMFARepository(&postgres.DB{DB: h.db}), cipher, "OpenCTEM")
	return h
}

func (h *lockoutHarness) forgetMFA(u *userdom.User) {
	h.t.Cleanup(func() {
		h.exec(`DELETE FROM user_mfa_recovery_codes WHERE user_id = $1`, u.ID().String())
		h.exec(`DELETE FROM user_mfa WHERE user_id = $1`, u.ID().String())
	})
}

// enroll turns two-factor on and returns the secret and the recovery codes.
func (h *lockoutHarness) enroll(u *userdom.User) (string, []string) {
	h.t.Helper()
	ctx := context.Background()
	h.forgetMFA(u)
	setup, err := h.svc.BeginMFASetup(ctx, u.ID().String(), "")
	if err != nil {
		h.t.Fatalf("setup: %v", err)
	}
	code, _ := totp.Code(setup.Secret, time.Now())
	codes, err := h.svc.EnableMFA(ctx, auditapp.AuditContext{}, u.ID().String(), rightPassword, code)
	if err != nil {
		h.t.Fatalf("enable: %v", err)
	}
	// Lets the same 30 s window give another usable code.
	h.exec(`UPDATE user_mfa SET last_used_step = 0 WHERE user_id = $1`, u.ID().String())
	return setup.Secret, codes
}

func (h *lockoutHarness) unusedCodes(u *userdom.User) (n int) {
	h.t.Helper()
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM user_mfa_recovery_codes
		WHERE user_id = $1 AND used_at IS NULL`, u.ID().String()).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// linkedCode runs the code step that follows a sign-in without the password.
func (h *lockoutHarness) linkedCode(u *userdom.User, ip string, in VerifyMFAInput) error {
	h.t.Helper()
	ctx := context.Background()
	info, err := h.svc.LinkedSignInChallenge(ctx, u, ip, "test")
	if err != nil {
		h.t.Fatalf("challenge: %v", err)
	}
	in.Token, in.IPAddress, in.UserAgent = info.Token, ip, "test"
	_, err = h.svc.VerifyMFALogin(ctx, in)
	return err
}

// The count unknown places share is of passwords: it does not stop the code
// step of a person who signed in another way.
func TestSignInPlaces_CodeStepHasItsOwnCount_DB(t *testing.T) {
	h := newMFAHarness(t)
	u := h.account()
	secret, _ := h.enroll(u)
	h.closeShared(u)
	before := h.shared(u)

	code, _ := totp.Code(secret, time.Now())
	if err := h.linkedCode(u, "192.0.2.60", VerifyMFAInput{Code: code}); err != nil {
		t.Fatalf("code step after a linked sign-in, shared pause on: %v", err)
	}
	if got := h.shared(u); got.Count != before.Count {
		t.Fatalf("the code step changed the shared count: %+v", got)
	}

	// An open session asked for the code.
	sid := shared.NewID()
	sess, err := sessiondom.NewWithID(sid, u.ID(), "tok-"+sid.String(), "192.0.2.61", "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := h.svc.sessionRepo.Create(ctx, sess); err != nil {
		t.Fatal(err)
	}
	info, err := h.svc.organizationSessionChallenge(ctx, sess, u, "192.0.2.61", "test")
	if err != nil {
		t.Fatalf("session challenge: %v", err)
	}
	_, err = h.svc.VerifyMFALogin(ctx, VerifyMFAInput{Token: info.Token, Code: "000000", IPAddress: "192.0.2.61"})
	if !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("code step of an open session, shared pause on: %v, want the code judged", err)
	}
}

// Unknown places have one count of codes for the account: codes cannot be
// tried on one network after another.
func TestSignInPlaces_CodeStepCountIsOnePerAccount_DB(t *testing.T) {
	h := newMFAHarness(t)
	u := h.account()
	secret, _ := h.enroll(u)
	var locked *AccountLockedError
	for i := range 5 {
		err := h.linkedCode(u, fmt.Sprintf("10.7.%d.1", i), VerifyMFAInput{Code: "000000"})
		if !errors.Is(err, ErrMFACodeInvalid) && !errors.As(err, &locked) {
			t.Fatalf("wrong code %d: %v", i+1, err)
		}
	}
	code, _ := totp.Code(secret, time.Now())
	if err := h.linkedCode(u, "10.7.99.1", VerifyMFAInput{Code: code}); !errors.As(err, &locked) {
		t.Fatalf("a sixth network after five wrong codes: %v, want paused", err)
	}
}

// failingCodeCount cannot count a code; passwords are counted.
type failingCodeCount struct{ *postgres.UserRepository }

func (f failingCodeCount) TrySignIn(ctx context.Context, id shared.ID, t userdom.DoorTry) (bool, error) {
	if t.Rule.Reason == userdom.FailedLoginWrongCode {
		return false, errors.New("database is away")
	}
	return f.UserRepository.TrySignIn(ctx, id, t)
}

// A refused try does not use up a recovery code.
func TestSignInPlaces_RefusedRecoveryCodeIsKept_DB(t *testing.T) {
	h := newMFAHarness(t)
	u := h.account()
	_, codes := h.enroll(u)
	before := h.unusedCodes(u)
	ctx := context.Background()
	repo := h.svc.userRepo.(*postgres.UserRepository)
	h.svc.userRepo = failingCodeCount{repo}

	if err := h.linkedCode(u, harnessIP, VerifyMFAInput{RecoveryCode: codes[0]}); err == nil {
		t.Fatal("a code that could not be counted was accepted")
	}
	if got := h.unusedCodes(u); got != before {
		t.Fatalf("refused sign-in: %d unused codes, want %d", got, before)
	}
	if err := h.svc.DisableMFA(ctx, auditapp.AuditContext{}, u.ID().String(), rightPassword, codes[0]); err == nil {
		t.Fatal("a code that could not be counted was accepted")
	}
	if got := h.unusedCodes(u); got != before {
		t.Fatalf("refused turn-off: %d unused codes, want %d", got, before)
	}

	// With the count back, the same code works once.
	h.svc.userRepo = repo
	if err := h.linkedCode(u, harnessIP, VerifyMFAInput{RecoveryCode: codes[0]}); err != nil {
		t.Fatalf("the code after the count came back: %v", err)
	}
	if got := h.unusedCodes(u); got != before-1 {
		t.Fatalf("%d unused codes, want %d", got, before-1)
	}
	if err := h.linkedCode(u, harnessIP, VerifyMFAInput{RecoveryCode: codes[0]}); err == nil {
		t.Fatal("a used recovery code worked twice")
	}
}

type failingStanding struct{ *postgres.UserRepository }

func (failingStanding) SignInStanding(context.Context, shared.ID, []byte) (userdom.SignInStanding, error) {
	return userdom.SignInStanding{}, errors.New("database is away")
}

// A sign-in that cannot be placed is refused.
func TestSignInPlaces_UnplacedTryIsRefused_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	h.svc.userRepo = failingStanding{h.svc.userRepo.(*postgres.UserRepository)}
	if token, err := h.from(u, rightPassword, harnessIP, ""); err == nil || token != "" {
		t.Fatalf("signed in without a place: %v", err)
	}
}

type clockAhead struct{ *postgres.UserRepository }

func (c clockAhead) SignInStanding(ctx context.Context, id shared.ID, key []byte) (userdom.SignInStanding, error) {
	st, err := c.UserRepository.SignInStanding(ctx, id, key)
	if st.CredentialsChangedAt != nil {
		at := st.CredentialsChangedAt.Add(time.Minute)
		st.CredentialsChangedAt = &at
	}
	return st, err
}

// The cookie given after two-factor enrolment counts also when the database
// clock is ahead of the application's.
func TestSignInPlaces_CookieAfterEnrolment_DB(t *testing.T) {
	h := newMFAHarness(t)
	u := h.account()
	h.forgetMFA(u)
	h.svc.userRepo = clockAhead{h.svc.userRepo.(*postgres.UserRepository)}
	ctx := context.Background()
	info, err := h.svc.issueMFAChallenge(ctx, u.ID(), mfa.PurposeEnroll, harnessIP, "test")
	if err != nil {
		t.Fatal(err)
	}
	setup, err := h.svc.BeginMFAEnrollmentFromChallenge(ctx, info.Token, "")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.Code(setup.Secret, time.Now())
	res, _, err := h.svc.CompleteMFAEnrollmentFromChallenge(ctx, CompleteMFAEnrollmentInput{Token: info.Token, Code: code, IPAddress: harnessIP})
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	p, err := h.svc.placeOf(ctx, u.ID(), "203.0.113.9", res.DeviceToken)
	if err != nil {
		t.Fatal(err)
	}
	if p.door.Kind != userdom.DoorBrowser {
		t.Fatalf("the new cookie does not count: %v", p.door.Kind)
	}
}

// A completed sign-in leaves the count of the signed-in checks; a right check
// clears it.
func TestSignInPlaces_SignInKeepsSignedInCount_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	change := func(current string) error {
		return h.svc.ChangePassword(context.Background(), u.ID().String(), ChangePasswordInput{CurrentPassword: current, NewPassword: "Other-Horse-Battery-9"})
	}
	for range 4 {
		if err := change(wrongPassword); !errors.Is(err, ErrPasswordMismatch) {
			t.Fatalf("wrong current password: %v", err)
		}
	}
	h.accepts(u, harnessIP, "", "sign-in")
	if got := h.own(u); got.Count != 4 {
		t.Fatalf("signed-in count after a sign-in %d, want 4", got.Count)
	}
	if err := change(rightPassword); err != nil {
		t.Fatalf("change: %v", err)
	}
	if got := h.own(u); got.Count != 0 {
		t.Fatalf("signed-in count after a right check %d, want 0", got.Count)
	}
}

// Networks pushed out of the known ones leave no row behind.
func TestSignInPlaces_ForgottenNetworksAreRemoved_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	for i := range userdom.KnownNetworksKept + 5 {
		h.accepts(u, fmt.Sprintf("10.6.%d.1", i), "", "sign-in from another network")
	}
	if got := h.doors(u); got != userdom.KnownNetworksKept {
		t.Fatalf("%d rows, want %d", got, userdom.KnownNetworksKept)
	}
}

// The console's directory sees a failure at a known place, and ages the shared
// count as the sign-in does.
func TestSignInPlaces_DirectorySeesEveryPlace_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	h.accepts(u, harnessIP, "", "first sign-in")
	for range 5 {
		h.refuses(u, wrongPassword, harnessIP, "", "wrong password at the known network")
	}
	ctx := context.Background()
	directory := postgres.NewPlatformUserDirectory(&postgres.DB{DB: h.db})
	got, err := directory.Get(ctx, u.ID())
	if err != nil {
		t.Fatal(err)
	}
	if got.LastFailedLoginAt == nil || got.LastFailedLoginReason != userdom.FailedLoginWrongPassword {
		t.Fatalf("last failure of a known place: %v %q", got.LastFailedLoginAt, got.LastFailedLoginReason)
	}

	h.exec(`UPDATE users SET failed_login_attempts = 12, locked_until = NULL,
		last_failed_login_at = NOW() - INTERVAL '25 hours' WHERE id = $1`, u.ID().String())
	got, err = directory.Get(ctx, u.ID())
	if err != nil {
		t.Fatal(err)
	}
	if got.FailedLogins != 0 {
		t.Fatalf("shared count a day later shown as %d, want 0", got.FailedLogins)
	}
}
