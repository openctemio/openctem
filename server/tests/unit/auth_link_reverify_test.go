package unit

import (
	"context"
	"errors"
	"testing"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
)

// reverifyGate is a session re-verification gate: err until the person
// proved it with any factor.
type reverifyGate struct{ err error }

func (g *reverifyGate) RequireRecentAuth(context.Context, string) error { return g.err }

// A sign-in method change that carries no code or password takes a recent
// re-verification of the session at the critical tier with any factor
// (research note 549 OD-11): allowed once re-verified, refused before, and a
// typed proof that is sent is still checked as typed.
func TestLinkProofReverification(t *testing.T) {
	ctx := context.Background()
	actx := auditsvc.AuditContext{}
	errStepUp := errors.New("step up required")
	for _, purpose := range []string{authapp.LinkProofLinkStart, authapp.LinkProofPendingLink, authapp.LinkProofUnlink} {
		t.Run(purpose, func(t *testing.T) {
			t.Run("no proof, not re-verified: refused", func(t *testing.T) {
				h, sess := newLinkProofHarness(t)
				h.svc.SetStepUpGate(&reverifyGate{err: errStepUp})
				id := h.seedUser(t, "t@example.com")
				h.enroll(t, id)
				sid := sess.signIn()
				if _, err := h.svc.VerifyLinkProof(ctx, actx, id.String(), sid, authapp.StepUpProof{}, purpose); !errors.Is(err, errStepUp) {
					t.Fatalf("no proof, not re-verified: %v", err)
				}
				if h.audits.count(audit.ActionAuthStepUp) != 0 {
					t.Fatalf("a refused change was audited as confirmed: %v", h.audits.actions)
				}
			})
			t.Run("no proof, re-verified: allowed, audited, opens no window", func(t *testing.T) {
				h, sess := newLinkProofHarness(t)
				h.svc.SetStepUpGate(&reverifyGate{})
				id := h.seedUser(t, "t@example.com")
				h.enroll(t, id)
				sid := sess.signIn()
				m, err := h.svc.VerifyLinkProof(ctx, actx, id.String(), sid, authapp.StepUpProof{}, purpose)
				if err != nil || m != authapp.StepUpReverified {
					t.Fatalf("re-verified: %q %v", m, err)
				}
				if sess.marks != 0 {
					t.Fatalf("a link proof opened a step-up window (%d stamps)", sess.marks)
				}
				if h.audits.count(audit.ActionAuthStepUp) != 1 {
					t.Fatalf("audit: %v", h.audits.actions)
				}
			})
			t.Run("account without a code or password (passkey or provider only) can re-verify", func(t *testing.T) {
				h, sess := newLinkProofHarness(t)
				h.svc.SetStepUpGate(&reverifyGate{})
				u, err := user.NewOAuthUser("g@example.com", "G", "", user.AuthProviderGoogle)
				if err != nil {
					t.Fatal(err)
				}
				_ = h.users.Create(ctx, u)
				sid := sess.signIn()
				if _, err := h.svc.VerifyLinkProof(ctx, actx, u.ID().String(), sid, authapp.StepUpProof{}, purpose); err != nil {
					t.Fatalf("re-verified account without a typed factor: %v", err)
				}
			})
			t.Run("re-verified but no live session of this user: refused", func(t *testing.T) {
				h, _ := newLinkProofHarness(t)
				h.svc.SetStepUpGate(&reverifyGate{})
				id := h.seedUser(t, "p@example.com")
				for _, sid := range []string{"", "not-an-id", shared.NewID().String()} {
					if _, err := h.svc.VerifyLinkProof(ctx, actx, id.String(), sid, authapp.StepUpProof{}, purpose); !errors.Is(err, authapp.ErrLinkProofUnavailable) {
						t.Fatalf("session %q: %v", sid, err)
					}
				}
			})
			t.Run("a typed proof that is sent is still checked", func(t *testing.T) {
				h, sess := newLinkProofHarness(t)
				h.svc.SetStepUpGate(&reverifyGate{})
				id := h.seedUser(t, "p@example.com")
				sid := sess.signIn()
				if _, err := h.svc.VerifyLinkProof(ctx, actx, id.String(), sid, authapp.StepUpProof{Password: "wrong-password"}, purpose); !errors.Is(err, authapp.ErrLinkProofFailed) {
					t.Fatalf("wrong password with a re-verified session: %v", err)
				}
			})
			t.Run("no gate wired: a typed proof is still required", func(t *testing.T) {
				h, sess := newLinkProofHarness(t)
				id := h.seedUser(t, "p@example.com")
				sid := sess.signIn()
				if _, err := h.svc.VerifyLinkProof(ctx, actx, id.String(), sid, authapp.StepUpProof{}, purpose); !errors.Is(err, authapp.ErrLinkProofRequired) {
					t.Fatalf("no gate, no proof: %v", err)
				}
			})
		})
	}
}
