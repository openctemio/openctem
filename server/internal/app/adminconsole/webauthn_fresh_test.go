package adminconsole

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/totp"
)

// confirmWithKey answers a security-key request for one action ("" for the
// step-up window).
func (w *waHarness) confirmWithKey(t *testing.T, token string, k *virtualKey, action string) *admin.Session {
	t.Helper()
	ctx := context.Background()
	sess := w.session(t, token)
	opts, err := w.svc.BeginWebAuthnStepUp(ctx, w.admin, sess, action, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.svc.FinishWebAuthnStepUp(ctx, w.admin, sess, k.get(t, opts, w.userHandle()), client); err != nil {
		t.Fatalf("step-up: %v", err)
	}
	return w.session(t, token)
}

// plainUnlock is the context of an unlock that confirms no other action, as
// the unlock route builds it.
func plainUnlock(ctx context.Context) context.Context {
	return admin.WithStepUpTarget(admin.WithFreshStepUpOpensWindow(ctx), admin.UnlockProofTarget(nil))
}

// A key confirmation given for one action pays for that action, once, within a
// minute, and for nothing else.
func TestFreshStepUpIsForOneActionSingleUseAndShortLived(t *testing.T) {
	w := newWAHarness(t)
	ctx := context.Background()
	_, token := w.enroll(t)
	k := newVirtualKey(t)
	w.register(t, token, k, "key")
	fresh := admin.WithFreshStepUp(ctx)
	refused := func(what string, ctx context.Context, action string) {
		t.Helper()
		if err := w.svc.ConfirmProtected(ctx, w.admin, w.session(t, token), "", action, client); !errors.Is(err, admin.ErrStepUpRequired) {
			t.Fatalf("%s: %v, want step-up required", what, err)
		}
	}

	w.confirmWithKey(t, token, k, "webauthn.register")
	refused("another fresh action", fresh, "recovery_codes.generate")
	refused("elevation", admin.WithFreshStepUpOpensWindow(ctx), "console.elevate")
	refused("an ordinary action", ctx, "admin.provision")
	if err := w.svc.ConfirmProtected(fresh, w.admin, w.session(t, token), "", "webauthn.register", client); err != nil {
		t.Fatalf("the action it was given for: %v", err)
	}
	refused("the same action again", fresh, "webauthn.register")

	// Older than a minute: refused.
	w.confirmWithKey(t, token, k, "webauthn.register")
	w.clock = w.clock.Add(admin.FreshStepUpWindow + time.Second)
	refused("a stale confirmation", fresh, "webauthn.register")

	// A later confirmation replaces the earlier one.
	w.confirmWithKey(t, token, k, "webauthn.register")
	w.confirmWithKey(t, token, k, "recovery_codes.generate")
	refused("a replaced confirmation", fresh, "webauthn.register")

	// Elevation opens the window for the actions after it.
	w.confirmWithKey(t, token, k, "console.elevate")
	if err := w.svc.ConfirmProtected(plainUnlock(ctx), w.admin, w.session(t, token), "", "console.elevate", client); err != nil {
		t.Fatalf("elevation with its own confirmation: %v", err)
	}
	if err := w.svc.ConfirmProtected(ctx, w.admin, w.session(t, token), "", "admin.provision", client); err != nil {
		t.Fatalf("window after elevation: %v", err)
	}

	for _, bad := range []string{"Webauthn", "a b", "x;y", ".x", strings.Repeat("a", 81)} {
		if _, err := w.svc.BeginWebAuthnStepUp(ctx, w.admin, w.session(t, token), bad, ""); !errors.Is(err, admin.ErrInvalidStepUpAction) {
			t.Errorf("action %q: %v", bad, err)
		}
	}
}

func TestFreshStepUpWithTOTPCode(t *testing.T) {
	w := newWAHarness(t)
	ctx := context.Background()
	secret, token := w.enroll(t)
	w.clock = w.clock.Add(totp.Period)
	code, _ := totp.Code(secret, w.clock)
	sess := w.session(t, token)
	if err := w.svc.ConfirmProtected(admin.WithFreshStepUp(ctx), w.admin, sess, code, "webauthn.register", client); err != nil {
		t.Fatalf("fresh code: %v", err)
	}
	// A code opens no window for the next action.
	if w.session(t, token).SteppedUp(w.clock) {
		t.Fatal("a fresh code must not open the step-up window")
	}
}

// Elevating the session takes a fresh proof: a window another action opened
// (a step-up for something else) does not elevate, a fresh code does, and the
// code then opens the window for the next protected action.
func TestElevationNeedsAFreshProofThenOpensTheWindow(t *testing.T) {
	w := newWAHarness(t)
	ctx := context.Background()
	secret, token := w.enroll(t)
	elevate := admin.WithFreshStepUpOpensWindow(ctx)

	// Another action's step-up window is open (a code spent on it): no code
	// for elevation is refused.
	w.clock = w.clock.Add(totp.Period)
	code, _ := totp.Code(secret, w.clock)
	if err := w.svc.ConfirmProtected(ctx, w.admin, w.session(t, token), code, "admin.provision", client); err != nil {
		t.Fatalf("setup step-up: %v", err)
	}
	// Past the one-minute freshness the window of another action is no proof
	// for elevation, though it is still open for ordinary actions.
	w.clock = w.clock.Add(2 * time.Minute)
	if !w.session(t, token).SteppedUp(w.clock) {
		t.Fatal("test setup: the window should be open")
	}
	if err := w.svc.ConfirmProtected(elevate, w.admin, w.session(t, token), "", "console.elevate", client); !errors.Is(err, admin.ErrStepUpRequired) {
		t.Fatalf("elevation on another action's window: %v, want step-up required", err)
	}

	// A fresh code elevates and opens a new window at that moment.
	w.clock = w.clock.Add(time.Minute)
	code, _ = totp.Code(secret, w.clock)
	if err := w.svc.ConfirmProtected(elevate, w.admin, w.session(t, token), code, "console.elevate", client); err != nil {
		t.Fatalf("fresh code for elevation: %v", err)
	}
	later := w.clock.Add(admin.StepUpWindow - time.Second)
	if !w.session(t, token).SteppedUp(later) {
		t.Fatal("the elevation code must open the window for the next protected action")
	}
	// Plain protected action rides that window with no code.
	if err := w.svc.ConfirmProtected(ctx, w.admin, w.session(t, token), "", "admin.provision", client); err != nil {
		t.Fatalf("next protected action in the window: %v", err)
	}
}

// A key confirmation older than a minute does not elevate; a just-given one
// does, is spent, and the window is open again afterwards.
func TestElevationWithSecurityKey(t *testing.T) {
	w := newWAHarness(t)
	ctx := context.Background()
	_, token := w.enroll(t)
	k := newVirtualKey(t)
	w.register(t, token, k, "key")
	elevate := plainUnlock(ctx)

	w.confirmWithKey(t, token, k, "console.elevate")
	w.clock = w.clock.Add(admin.FreshStepUpWindow + time.Second)
	if err := w.svc.ConfirmProtected(elevate, w.admin, w.session(t, token), "", "console.elevate", client); !errors.Is(err, admin.ErrStepUpRequired) {
		t.Fatalf("a key check older than a minute must not elevate: %v", err)
	}
	sess := w.confirmWithKey(t, token, k, "console.elevate")
	if err := w.svc.ConfirmProtected(elevate, w.admin, sess, "", "console.elevate", client); err != nil {
		t.Fatalf("just-given key check: %v", err)
	}
	if !w.session(t, token).SteppedUp(w.clock) {
		t.Fatal("elevating with a key must leave the step-up window open")
	}
}

// Under "require WebAuthn" an administrator without a key keeps TOTP until the
// grace deadline set at the policy switch, then is refused.
func TestRequireWebAuthnGraceDeadline(t *testing.T) {
	w := newWAHarness(t)
	ctx := context.Background()
	_, token := w.enroll(t)
	w.register(t, token, newVirtualKey(t), "one")
	w.register(t, token, newVirtualKey(t), "two")
	if _, err := w.svc.GenerateRecoveryCodes(ctx, w.admin, client); err != nil {
		t.Fatal(err)
	}
	switched := w.clock
	if _, err := w.svc.SetMFAPolicy(ctx, w.admin, admin.ConsoleMFAPolicy{RequireWebAuthn: true}, 0, client); err != nil {
		t.Fatal(err)
	}
	p, version, _ := w.svc.MFAPolicy(ctx)
	if p.GraceUntil == nil || !p.GraceUntil.Equal(switched.Add(7*24*time.Hour)) {
		t.Fatalf("grace deadline: %v", p.GraceUntil)
	}
	// Saving the policy again while on keeps the deadline.
	w.clock = w.clock.Add(time.Hour)
	if _, err := w.svc.SetMFAPolicy(ctx, w.admin, admin.ConsoleMFAPolicy{RequireWebAuthn: true}, version, client); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := w.svc.MFAPolicy(ctx); !again.GraceUntil.Equal(*p.GraceUntil) {
		t.Fatalf("deadline moved to %v", again.GraceUntil)
	}

	ou := &SignedInUser{UserID: shared.NewID(), Email: "two@acme.io", Name: "Two", Active: true}
	oa := admin.Reconstitute(shared.NewID(), "two@acme.io", "Two", admin.AdminRoleOpsAdmin, true,
		&ou.UserID, nil, "", 0, nil, nil, "", w.clock, nil, w.clock)
	w.admins.byID[oa.ID().String()] = oa
	w.admins.userLink[ou.UserID.String()] = oa.ID().String()
	w.accounts.sessions["refresh-two"] = ou

	st, err := w.svc.FactorStatus(ctx, oa)
	if err != nil || !st.TOTPAllowed() {
		t.Fatalf("inside the grace: %+v %v", st, err)
	}
	res, err := w.svc.Start(ctx, "refresh-two", password, client)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.Code(res.Secret, w.clock)
	if _, _, err := w.svc.VerifyMFA(ctx, res.PendingToken, code, client); err != nil {
		t.Fatalf("TOTP inside the grace: %v", err)
	}

	w.clock = p.GraceUntil.Add(time.Second)
	st, _ = w.svc.FactorStatus(ctx, oa)
	if st.TOTPAllowed() {
		t.Fatal("TOTP must be refused after the grace deadline")
	}
	res, err = w.svc.Start(ctx, "refresh-two", password, client)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range res.Methods {
		if m == MethodTOTP {
			t.Fatalf("TOTP offered after the grace: %v", res.Methods)
		}
	}
	code, _ = totp.Code(res.Secret, w.clock)
	if _, _, err := w.svc.VerifyMFA(ctx, res.PendingToken, code, client); !errors.Is(err, admin.ErrWebAuthnRequired) {
		t.Fatalf("TOTP after the grace: %v", err)
	}
	// A break-glass account is never refused.
	if !(admin.FactorStatus{PolicyRequires: true, BreakGlassExempted: true, GraceOver: true}).TOTPAllowed() {
		t.Fatal("break-glass keeps TOTP")
	}
	// Switched off: no deadline.
	if _, err := w.svc.SetMFAPolicy(ctx, w.admin, admin.ConsoleMFAPolicy{}, version+1, client); err != nil {
		t.Fatal(err)
	}
	if off, _, _ := w.svc.MFAPolicy(ctx); off.GraceUntil != nil {
		t.Fatalf("deadline kept after switching off: %v", off.GraceUntil)
	}
}

type recordingNotifier struct {
	mu    sync.Mutex
	kinds []string
	last  FactorNotice
}

func (r *recordingNotifier) NotifyFactorChange(_ context.Context, n FactorNotice) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kinds = append(r.kinds, n.Kind)
	r.last = n
	return nil
}

// Every key added and every recovery-code regeneration emails the administrator.
func TestFactorChangesEmailTheAdministrator(t *testing.T) {
	w := newWAHarness(t)
	ctx := context.Background()
	n := &recordingNotifier{}
	w.svc.SetFactorChangeNotifier(n)
	_, token := w.enroll(t)
	w.register(t, token, newVirtualKey(t), "yubikey")
	if len(n.kinds) != 1 || n.kinds[0] != FactorKeyAdded || n.last.Detail != "yubikey" || n.last.AdminEmail != w.admin.Email() {
		t.Fatalf("after adding a key: %+v %v", n.last, n.kinds)
	}
	if _, err := w.svc.GenerateRecoveryCodes(ctx, w.admin, client); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.GenerateRecoveryCodes(ctx, w.admin, client); err != nil {
		t.Fatal(err)
	}
	want := []string{FactorKeyAdded, FactorRecoveryCodesRegenerated, FactorRecoveryCodesRegenerated}
	if len(n.kinds) != len(want) || n.kinds[1] != want[1] || n.kinds[2] != want[2] {
		t.Fatalf("notices %v, want %v", n.kinds, want)
	}
}

// The per-request enrollment gate reads the factor policy once per administrator,
// not on every console request, and sees a change made on this instance at once.
func TestEnrollmentGateFactorStatusIsCached(t *testing.T) {
	w := newWAHarness(t)
	ctx := context.Background()
	_, token := w.enroll(t)
	base := w.factors.lists
	for range 5 {
		if _, _, err := w.svc.AuthenticateSession(ctx, token); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.factors.lists - base; n != 1 {
		t.Fatalf("5 requests ran %d factor lookups, want 1", n)
	}
	w.register(t, token, newVirtualKey(t), "k")
	_, sess, _ := w.svc.AuthenticateSession(ctx, token)
	if sess.EnrollmentRequired {
		t.Fatal("policy is off")
	}
	// Expires after the TTL.
	before := w.factors.lists
	w.clock = w.clock.Add(factorCacheTTL + time.Second)
	if _, _, err := w.svc.AuthenticateSession(ctx, token); err != nil {
		t.Fatal(err)
	}
	if w.factors.lists == before {
		t.Fatal("cache never expires")
	}
}

// An action that asks for its own fresh confirmation takes the one given for it.
func TestFreshStepUpTakesItsOwnConfirmation(t *testing.T) {
	ctx := context.Background()
	fresh := map[string]context.Context{
		"fresh":     admin.WithFreshStepUp(ctx),
		"elevation": admin.WithFreshStepUpOpensWindow(ctx),
	}
	for name, need := range fresh {
		t.Run(name+" after a code", func(t *testing.T) {
			w := newWAHarness(t)
			secret, token := w.enroll(t)
			w.clock = w.clock.Add(totp.Period)
			code, _ := totp.Code(secret, w.clock)
			if err := w.svc.ConfirmProtected(ctx, w.admin, w.session(t, token), code, "admin.provision", client); err != nil {
				t.Fatalf("setup: %v", err)
			}
			w.clock = w.clock.Add(time.Second)
			if err := w.svc.ConfirmProtected(need, w.admin, w.session(t, token), "", "webauthn.register", client); !errors.Is(err, admin.ErrStepUpRequired) {
				t.Fatalf("want its own confirmation asked for: %v", err)
			}
			// The ordinary window is still there: nothing was spent.
			if err := w.svc.ConfirmProtected(ctx, w.admin, w.session(t, token), "", "admin.provision", client); err != nil {
				t.Fatalf("ordinary window: %v", err)
			}
		})
		t.Run(name+" after a key", func(t *testing.T) {
			w := newWAHarness(t)
			_, token := w.enroll(t)
			k := newVirtualKey(t)
			w.register(t, token, k, "key")
			sess := w.confirmWithKey(t, token, k, "console.elevate")
			if err := w.svc.ConfirmProtected(need, w.admin, sess, "", "webauthn.register", client); !errors.Is(err, admin.ErrStepUpRequired) {
				t.Fatalf("want its own confirmation asked for: %v", err)
			}
		})
	}
}
