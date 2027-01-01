package unit

import (
	"context"
	"errors"
	"testing"
	"time"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Step-up re-authentication (RFC-052 D-2): TOTP when enrolled (never a
// recovery code, never a replayed step), else the password; failures count
// towards the lockout.
func TestStepUp(t *testing.T) {
	ctx := context.Background()

	t.Run("password account without TOTP needs the password", func(t *testing.T) {
		h := newMFAHarness(t)
		uid := h.seedUser(t, "p@example.com").String()
		if m, _ := h.svc.StepUpMethodFor(ctx, uid, ""); m != authapp.StepUpPassword {
			t.Fatalf("method %q", m)
		}
		if err := h.svc.VerifyStepUp(ctx, uid, "", "", authapp.StepUpProof{}); !errors.Is(err, authapp.ErrStepUpRequired) {
			t.Fatalf("no proof: %v", err)
		}
		if err := h.svc.VerifyStepUp(ctx, uid, "", "", authapp.StepUpProof{Password: "wrong-password"}); !errors.Is(err, authapp.ErrStepUpFailed) {
			t.Fatalf("wrong password: %v", err)
		}
		if err := h.svc.VerifyStepUp(ctx, uid, "", "", authapp.StepUpProof{Password: mfaTestPassword}); err != nil {
			t.Fatalf("right password: %v", err)
		}
	})

	t.Run("TOTP account needs a fresh code; password and recovery codes do not count", func(t *testing.T) {
		h := newMFAHarness(t)
		id := h.seedUser(t, "t@example.com")
		uid := id.String()
		secret, recovery := h.enroll(t, id)
		h.forgetLastStep(id)
		if m, _ := h.svc.StepUpMethodFor(ctx, uid, ""); m != authapp.StepUpTOTP {
			t.Fatalf("method %q", m)
		}
		if err := h.svc.VerifyStepUp(ctx, uid, "", "", authapp.StepUpProof{Password: mfaTestPassword}); !errors.Is(err, authapp.ErrStepUpRequired) {
			t.Fatalf("password instead of TOTP: %v", err)
		}
		if err := h.svc.VerifyStepUp(ctx, uid, "", "", authapp.StepUpProof{TOTP: recovery[0]}); !errors.Is(err, authapp.ErrStepUpFailed) {
			t.Fatalf("recovery code: %v", err)
		}
		code := currentCode(t, secret)
		if err := h.svc.VerifyStepUp(ctx, uid, "", "", authapp.StepUpProof{TOTP: code}); err != nil {
			t.Fatalf("valid code: %v", err)
		}
		if err := h.svc.VerifyStepUp(ctx, uid, "", "", authapp.StepUpProof{TOTP: code}); !errors.Is(err, authapp.ErrStepUpFailed) {
			t.Fatalf("replayed code: %v", err)
		}
	})

	t.Run("failures lock the account", func(t *testing.T) {
		h := newMFAHarness(t)
		uid := h.seedUser(t, "l@example.com").String()
		var err error
		for range 20 {
			err = h.svc.VerifyStepUp(ctx, uid, "", "", authapp.StepUpProof{Password: "wrong-password"})
			if errors.Is(err, authapp.ErrAccountLocked) {
				break
			}
		}
		if !errors.Is(err, authapp.ErrAccountLocked) {
			t.Fatalf("no lockout after repeated failures: %v", err)
		}
		if err := h.svc.VerifyStepUp(ctx, uid, "", "", authapp.StepUpProof{Password: mfaTestPassword}); err == nil {
			t.Fatal("a locked account passed step-up")
		}
	})
}

// A proof given for an action that carries its own (a sensor pairing
// approval) also opens the session's window; a refused one opens nothing.
func TestVerifySessionStepUp_OpensTheWindowOnlyForAnAcceptedProof(t *testing.T) {
	ctx := context.Background()
	h, sess := newLinkProofHarness(t)
	uid, sid := h.seedUser(t, "p@example.com").String(), sess.signIn()
	for name, proof := range map[string]authapp.StepUpProof{"no proof": {}, "wrong password": {Password: "wrong-password"}} {
		if opened, err := h.svc.VerifySessionStepUp(ctx, uid, sid, "", proof); err == nil || opened || sess.marks != 0 {
			t.Fatalf("%s: %v, window opened %d times", name, err, sess.marks)
		}
	}
	if opened, err := h.svc.VerifySessionStepUp(ctx, uid, sid, "", authapp.StepUpProof{Password: mfaTestPassword}); err != nil || !opened || sess.marks != 1 {
		t.Fatalf("right password: %v, window opened %d times, want 1", err, sess.marks)
	}
}

// providerAsked is a session store whose sessions were last proved at the time
// the identity provider says it authenticated the person.
type providerAsked struct {
	*linkProofSessions
	ago time.Duration
}

func (s providerAsked) RecentAuthAt(context.Context, shared.ID, shared.ID, shared.ID) (time.Time, error) {
	return time.Now().Add(-s.ago), nil
}

// An account with neither password nor code proves itself by a sign-in the
// person was asked for, not by a session the provider opened without asking.
func TestStepUp_SilentProviderSignInIsNoProof(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		ago  time.Duration
		want error
	}{
		"session is new, the person was asked hours ago": {8 * time.Hour, authapp.ErrStepUpRequired},
		"the person was asked just now":                  {time.Minute, nil},
	} {
		t.Run(name, func(t *testing.T) {
			h, inner := newLinkProofHarness(t)
			svc := authapp.NewAuthService(h.users, providerAsked{inner, c.ago}, newMockAuthRefreshTokenRepo(), h.tenants,
				auditsvc.NewAuditService(h.audits, logger.NewNop()), defaultAuthTestConfig(), logger.NewNop())
			u, err := user.NewFederatedUser("sso@example.com", "SSO", "", user.AuthProviderOIDC)
			if err != nil {
				t.Fatal(err)
			}
			h.users.users[u.ID().String()] = u
			sess, err := session.New(u.ID(), "token", "", "", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			sess.SetAuthMethod(session.AuthMethodSSO)
			h.sessions.sessions[sess.ID().String()] = sess
			err = svc.VerifyStepUp(ctx, u.ID().String(), sess.ID().String(), "", authapp.StepUpProof{})
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}
