package auth

// Asking for a password reset again on a real database
// (docs/specs/sign-in-with-the-right-password.md, R20 and R21).

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/pkg/crypto"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

func (h *lockoutHarness) askReset(u *userdom.User, byAdministrator bool) string {
	h.t.Helper()
	res, err := h.svc.ForgotPassword(context.Background(), ForgotPasswordInput{Email: u.Email(), ByAdministrator: byAdministrator})
	if err != nil {
		h.t.Fatalf("forgot password: %v", err)
	}
	return res.Token
}

// administratorLink stores a link as the console's "Reset link" does.
func (h *lockoutHarness) administratorLink(u *userdom.User) string {
	h.t.Helper()
	token := "administrator-link-" + uniqueSuffix()
	h.exec(`UPDATE users SET password_reset_token = $2, password_reset_expires_at = NOW() + INTERVAL '1 hour' WHERE id = $1`,
		u.ID().String(), crypto.HashToken(token))
	return token
}

func (h *lockoutHarness) reset(token string) error {
	return h.svc.ResetPassword(context.Background(), ResetPasswordInput{Token: token, NewPassword: "Another-Horse-Battery-7"})
}

// mailAge moves the send of the mailed link into the past.
func (h *lockoutHarness) mailAge(u *userdom.User, minutes int) {
	h.t.Helper()
	h.exec(`UPDATE users SET mail_reset_sent_at = mail_reset_sent_at - make_interval(mins => $2) WHERE id = $1`, u.ID().String(), minutes)
}

func TestResetLink_AskingAgainKeepsTheLinks_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	fromAdmin := h.administratorLink(u)

	var sent []string
	for range 10 {
		if token := h.askReset(u, false); token != "" {
			sent = append(sent, token)
		}
	}
	if len(sent) != 1 {
		t.Fatalf("10 requests made %d links, want 1", len(sent))
	}
	if err := h.reset(sent[0]); err != nil {
		t.Fatalf("the first mailed link: %v", err)
	}
	if err := h.reset(fromAdmin); !errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("the administrator's link after a reset: %v, want it ended", err)
	}
	if h.askReset(u, false) == "" {
		t.Fatal("no new link after a completed reset")
	}
}

func TestResetLink_TheAdministratorsLinkSurvives_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	fromAdmin := h.administratorLink(u)
	mailed := h.askReset(u, false)
	if mailed == "" {
		t.Fatal("no link")
	}
	if err := h.reset(fromAdmin); err != nil {
		t.Fatalf("the administrator's link: %v", err)
	}
	if err := h.reset(mailed); !errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("the mailed link after a reset: %v, want it ended", err)
	}
}

func TestResetLink_ANewOneAfterTheWait_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	first := h.askReset(u, false)
	h.mailAge(u, 14)
	if h.askReset(u, false) != "" {
		t.Fatal("a second link within 15 minutes")
	}
	h.mailAge(u, 2)
	second := h.askReset(u, false)
	if second == "" || second == first {
		t.Fatalf("no new link after 15 minutes: %q", second)
	}
	// An administrator who sends a link is not made to wait.
	third := h.askReset(u, true)
	if third == "" {
		t.Fatal("the administrator's send was held back")
	}
	if err := h.reset(third); err != nil {
		t.Fatalf("latest link: %v", err)
	}
}

func TestResetLink_ParallelRequestsMakeOne_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		sent int
	)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := h.svc.ForgotPassword(context.Background(), ForgotPasswordInput{Email: u.Email()})
			if err != nil {
				t.Error(err)
				return
			}
			if res.Token != "" {
				mu.Lock()
				sent++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if sent != 1 {
		t.Fatalf("20 parallel requests made %d links, want 1", sent)
	}
}

// Every other way a password or the account's way in changes ends the mailed
// link too.
func TestResetLink_EndsWithAPasswordChange_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	mailed := h.askReset(u, false)
	if err := h.svc.ChangePassword(context.Background(), u.ID().String(),
		ChangePasswordInput{CurrentPassword: rightPassword, NewPassword: "Another-Horse-Battery-7"}); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if err := h.reset(mailed); !errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("mailed link after a password change: %v, want it ended", err)
	}
}
