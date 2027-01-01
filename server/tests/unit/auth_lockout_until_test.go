package unit

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/openctemio/openctem/server/internal/app/auth"
)

// The lockout says until when only where the lock is already known to the
// person asking: a signed-in step-up and the second-factor step of a sign-in
// (the password was right). The password step keeps answering a locked
// account like a wrong password, the right password included, so it never
// tells a guesser that a guess was right.
func TestLockout_SaysUntilOnlyWhereTheLockIsKnown(t *testing.T) {
	ctx := context.Background()

	t.Run("second-factor step: the miss that locks says until when", func(t *testing.T) {
		h := newMFAHarness(t)
		uid := h.seedUser(t, "until@example.com")
		secret, _ := h.enroll(t, uid)
		bad := wrongCode(currentCode(t, secret))
		var err error
		for i := 0; i < 10 && !h.users.users[uid.String()].IsLocked(); i++ {
			ch := h.login(t, "until@example.com").MFAChallenge
			_, err = h.svc.VerifyMFALogin(ctx, auth.VerifyMFAInput{Token: ch.Token, Code: bad})
		}
		var locked *auth.AccountLockedError
		if !errors.As(err, &locked) || !errors.Is(err, auth.ErrAccountLocked) {
			t.Fatalf("the miss that locked the account must say so, got %v", err)
		}
		if !locked.Until.After(time.Now()) {
			t.Fatalf("the end of the lock is in the future, got %v", locked.Until)
		}

		// The password step: same answer as a wrong password, no time.
		_, err = h.svc.Login(ctx, auth.LoginInput{Email: "until@example.com", Password: mfaTestPassword})
		if !errors.Is(err, auth.ErrInvalidCredentials) || errors.As(err, &locked) {
			t.Fatalf("locked account at the password step: want only ErrInvalidCredentials, got %v", err)
		}
	})

	t.Run("signed-in step-up says until when", func(t *testing.T) {
		h := newMFAHarness(t)
		uid := h.seedUser(t, "stepup-until@example.com").String()
		var err error
		for range 20 {
			err = h.svc.VerifyStepUp(ctx, uid, "", "", auth.StepUpProof{Password: "wrong-password"})
			if errors.Is(err, auth.ErrAccountLocked) {
				break
			}
		}
		err = h.svc.VerifyStepUp(ctx, uid, "", "", auth.StepUpProof{Password: mfaTestPassword})
		var locked *auth.AccountLockedError
		if !errors.As(err, &locked) || !locked.Until.After(time.Now()) {
			t.Fatalf("a signed-in step-up on a locked account names the end of the lock, got %v", err)
		}
	})
}
