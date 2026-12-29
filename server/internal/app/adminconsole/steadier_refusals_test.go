package adminconsole

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/answerfloor"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A right password that the console still turns away waits like a wrong one,
// which the account side holds back itself (AccountDirectory.VerifyPassword).
func TestStart_RefusalAfterTheRightPasswordWaits(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(h *harness)
		wait bool
	}{
		{"not an administrator", func(h *harness) {
			h.accounts.sessions[refresh] = &SignedInUser{UserID: shared.NewID(), Active: true}
		}, true},
		{"account not active", func(h *harness) { h.user.Active = false }, true},
		{"administrator deactivated", func(h *harness) { h.admin.Deactivate() }, true},
		{"let in", func(*harness) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.set(h)
			var waited []time.Duration
			h.svc.answers = answerfloor.NewWithClock(answerfloor.SignIn, func() time.Time { return h.clock },
				func(_ context.Context, d time.Duration) { waited = append(waited, d) })
			_, err := h.svc.Start(context.Background(), refresh, password, client)
			if refused := errors.Is(err, admin.ErrInvalidCredentials); refused != tc.wait {
				t.Fatalf("got %v", err)
			}
			if tc.wait && (len(waited) != 1 || waited[0] != answerfloor.SignIn) || !tc.wait && len(waited) != 0 {
				t.Fatalf("waited %v", waited)
			}
		})
	}
}
