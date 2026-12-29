package unit

import (
	"context"
	"errors"
	"testing"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A wrong authenticator code typed on a signed-in account route (turn 2FA off,
// new recovery codes, move 2FA to a new authenticator) counts against the
// account lockout and is audited, as a wrong code at sign-in is. Before, these
// routes were bounded by the per-IP limit only.
func TestMFA_AccountRouteWrongCodesCountTowardLockout(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		try  func(h *mfaHarness, uid shared.ID, code string) error
	}{
		{"turn off", func(h *mfaHarness, uid shared.ID, code string) error {
			return h.svc.DisableMFA(ctx, auditsvc.AuditContext{}, uid.String(), mfaTestPassword, code)
		}},
		{"new recovery codes", func(h *mfaHarness, uid shared.ID, code string) error {
			_, err := h.svc.RegenerateRecoveryCodes(ctx, auditsvc.AuditContext{}, uid.String(), code)
			return err
		}},
		{"move to a new authenticator", func(h *mfaHarness, uid shared.ID, code string) error {
			_, err := h.svc.BeginMFAReplacement(ctx, uid.String(), mfaTestPassword, code, "")
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newMFAHarness(t)
			uid := h.seedUser(t, "codes@example.com")
			secret, _ := h.enroll(t, uid)
			h.forgetLastStep(uid)

			var err error
			for i := 0; i < 10; i++ {
				err = tc.try(h, uid, wrongCode(currentCode(t, secret)))
				if errors.Is(err, auth.ErrAccountLocked) {
					break
				}
				if !errors.Is(err, auth.ErrMFACodeInvalid) {
					t.Fatalf("guess %d: want ErrMFACodeInvalid, got %v", i, err)
				}
			}
			if !h.users.users[uid.String()].IsLocked() {
				t.Fatal("account not locked after repeated wrong codes")
			}
			if !h.audits.has(audit.ActionAuthMFAFailed) {
				t.Error("a refused code was not audited")
			}
			// Locked: even the right code is refused.
			if err := tc.try(h, uid, currentCode(t, secret)); !errors.Is(err, auth.ErrAccountLocked) {
				t.Fatalf("locked account with the right code: want ErrAccountLocked, got %v", err)
			}
		})
	}
}
