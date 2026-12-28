package adminconsole

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/totp"
)

// An administrator who signs in again before the first code sees the same
// secret in the same browser only
// (docs/specs/authenticator-setup-keeps-its-code.md).
func TestEnrolmentKeepsItsCode(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	start := func(setupToken string) *LoginResult {
		t.Helper()
		c := client
		c.SetupToken = setupToken
		res, err := h.svc.Start(ctx, refresh, password, c)
		if err != nil || res.Status != StatusMFAEnrollment || res.SetupToken == "" {
			t.Fatalf("start: %+v %v", res, err)
		}
		return res
	}
	// The fake stamps real time; the harness clock is fixed.
	madeAt := func(at time.Time) {
		h.console.mu.Lock()
		defer h.console.mu.Unlock()
		h.console.creds[h.admin.ID().String()].UpdatedAt = at
	}

	a := start("")
	madeAt(h.clock.Add(-14 * time.Minute))
	b := start(a.SetupToken)
	if b.Secret != a.Secret || b.OTPAuthURI != a.OTPAuthURI {
		t.Fatal("signing in again changed the secret")
	}
	if other := start(""); other.Secret == a.Secret {
		t.Fatal("the password alone shows the secret of an unfinished setup")
	}
	if again := start(a.SetupToken); again.Secret == a.Secret {
		t.Fatal("a replaced secret came back")
	}

	c := start("")
	madeAt(h.clock.Add(-16 * time.Minute))
	if late := start(c.SetupToken); late.Secret == c.Secret {
		t.Fatal("the same secret after 16 minutes")
	}

	d := start("")
	code, _ := totp.Code(d.Secret, h.clock)
	if _, _, err := h.svc.VerifyMFA(ctx, d.PendingToken, code, client); err != nil {
		t.Fatalf("verify: %v", err)
	}
	cl := client
	cl.SetupToken = d.SetupToken
	res, err := h.svc.Start(ctx, refresh, password, cl)
	if err != nil || res.Status != StatusMFARequired || res.Secret != "" || res.OTPAuthURI != "" || res.SetupToken != "" {
		t.Fatalf("an enrolled secret was shown again: %+v %v", res, err)
	}
}
