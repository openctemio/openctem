package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/answerfloor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/password"
)

// Refused sign-ins and sign-ups do the same password work and wait for the same
// moment, whatever the address is here (docs/specs/sign-in-with-the-right-password.md,
// R12 and R16 to R18). Work is counted, never timed.

// work is what one request did.
type work struct {
	runs  int             // bcrypt runs
	waits []time.Duration // what the floor still had to wait
}

// steadyHarness counts the work of h.svc on a clock that stands still.
type steadyHarness struct {
	*lockoutHarness
	done work
	// onWait runs while a request waits for the floor.
	onWait func()
}

func newSteadyHarness(t *testing.T) *steadyHarness {
	h := &steadyHarness{lockoutHarness: newLockoutHarness(t)}
	h.svc.passwordHasher = password.New(password.WithCost(4), password.WithPolicy(password.Policy{MinLength: 8}),
		password.OnRun(func() { h.done.runs++ }))
	h.svc.dummyPasswordHash() // made once per process
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	h.svc.answers = answerfloor.NewWithClock(answerfloor.SignIn, func() time.Time { return clock },
		func(_ context.Context, d time.Duration) {
			h.done.waits = append(h.done.waits, d)
			if n := h.db.Stats().InUse; n != 0 {
				t.Errorf("%d database connections held while the answer waits", n)
			}
			if h.onWait != nil {
				h.onWait()
			}
		})
	h.svc.signupPolicy = signupdom.Static{Mode: signupdom.ModeSelfService, Accounts: signupdom.AccountsOpen}
	return h
}

func (h *steadyHarness) take() work {
	w := h.done
	h.done = work{}
	return w
}

// addresses returns one fresh address of every kind the installation can know.
func (h *steadyHarness) addresses() map[string]string {
	h.t.Helper()
	out := map[string]string{"no account": "nobody-" + uniqueSuffix() + "@lock.example"}
	for kind, set := range map[string]string{
		"password":             `status = 'active'`,
		"another way only":     `auth_provider = 'microsoft', password_hash = NULL`,
		"no password set":      `password_hash = NULL`,
		"locked":               `failed_login_attempts = 5, locked_until = now() + interval '1 day'`,
		"suspended":            `status = 'suspended'`,
		"inactive":             `status = 'inactive'`,
		"address not verified": `email_verified = false`,
	} {
		u := h.account()
		h.exec(`UPDATE users SET `+set+` WHERE id = $1`, u.ID().String())
		out[kind] = u.Email()
	}
	return out
}

// typed are passwords whose stored form differs in length or letters.
var typed = map[string]string{
	"plain":           wrongPassword,
	"composed":        "Wrong-Hors\u00e9-Battery-9",
	"decomposed":      "Wrong-Horse\u0301-Battery-9",
	"72 bytes":        "Wr0ng-" + strings.Repeat("x", 66),
	"73 bytes":        "Wr0ng-" + strings.Repeat("x", 67),
	"72 when stored":  "Wr0ng-" + strings.Repeat("x", 64) + "e\u0301",
	"73 when stored":  "Wr0ng-" + strings.Repeat("x", 65) + "e\u0301",
	"all decomposed":  "Wr0ng-" + strings.Repeat("e\u0301", 33),
	"over when typed": "Wr0ng-" + strings.Repeat("e\u0301", 30),
}

func (h *steadyHarness) steady(what string, w work) {
	h.t.Helper()
	if len(w.waits) != 1 || w.waits[0] != answerfloor.SignIn {
		h.t.Errorf("%s: waited %v, want the whole floor once", what, w.waits)
	}
}

func TestRefusedSignIn_SameWorkForEveryAddress_DB(t *testing.T) {
	h := newSteadyHarness(t)
	for name, pw := range typed {
		runs := -1
		for kind, address := range h.addresses() {
			for way, try := range map[string]func() error{
				"sign-in": func() error {
					_, err := h.svc.Login(context.Background(), LoginInput{Email: address, Password: pw})
					return err
				},
				"console": func() error {
					_, err := h.svc.VerifyConsolePassword(context.Background(), address, pw, "", "", "")
					return err
				},
			} {
				what := way + ", " + name + ", " + kind
				h.take()
				if err := try(); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatalf("%s: %v, want ErrInvalidCredentials", what, err)
				}
				w := h.take()
				if runs == -1 {
					runs = w.runs
				}
				if w.runs != runs || w.runs == 0 {
					t.Errorf("%s: %d bcrypt runs, others %d", what, w.runs, runs)
				}
				h.steady(what, w)
			}
		}
	}
}

func TestRefusedSignIn_RightPassword_DB(t *testing.T) {
	h := newSteadyHarness(t)
	for kind, address := range h.addresses() {
		h.take()
		_, err := h.svc.Login(context.Background(), LoginInput{Email: address, Password: rightPassword})
		w := h.take()
		switch kind {
		case "password", "address not verified":
			// Let in, or asked to confirm the address: only the holder of the
			// password gets here, and is not delayed.
			if errors.Is(err, ErrInvalidCredentials) || len(w.waits) != 0 {
				t.Errorf("%s: %v, waited %v, want no delay", kind, err, w.waits)
			}
		case "suspended", "inactive":
			if !errors.Is(err, ErrAccountSuspended) {
				t.Errorf("%s: %v, want ErrAccountSuspended", kind, err)
			}
			h.steady(kind, w)
		default:
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("%s: %v, want ErrInvalidCredentials", kind, err)
			}
			h.steady(kind, w)
		}
	}
}

type everyoneIsBreakGlass struct{}

func (everyoneIsBreakGlass) IsBreakGlass(context.Context, shared.ID) bool { return true }

// A refusal decided after the password was right waits as well.
func TestRefusedSignIn_AfterTheCheck_DB(t *testing.T) {
	h := newSteadyHarness(t)
	h.svc.breakGlassGate = everyoneIsBreakGlass{}
	u := h.account()
	h.take()
	h.refuse(u, rightPassword)
	h.steady("refused after the check", h.take())
}

// The try is counted before the answer waits: the next one meets the new count.
func TestRefusedSignIn_CountedBeforeTheWait_DB(t *testing.T) {
	h := newSteadyHarness(t)
	u := h.account()
	var seen []int
	h.onWait = func() { seen = append(seen, h.state(u).Count) }
	for range 5 {
		h.refuse(u, wrongPassword)
	}
	if len(seen) != 5 || seen[0] != 1 || seen[4] != 5 {
		t.Fatalf("failures counted when the answer began to wait: %v, want 1 to 5", seen)
	}
}

func (h *steadyHarness) register(address, pw, name string) (*RegisterResult, error) {
	h.t.Helper()
	h.t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE email = $1`, address) })
	return h.svc.Register(context.Background(), RegisterInput{Email: address, Password: pw, Name: name})
}

func TestSignUp_SameWorkForEveryAddress_DB(t *testing.T) {
	h := newSteadyHarness(t)
	known := h.addresses()
	delete(known, "no account")
	for name, pw := range typed {
		h.take()
		_, wantErr := h.register("new-"+uniqueSuffix()+"@lock.example", pw, "Person")
		want := h.take()
		if wantErr == nil {
			h.steady("new address, "+name, want)
		}
		for kind, address := range known {
			_, err := h.register(address, pw, "Person")
			got := h.take()
			if (err == nil) != (wantErr == nil) || err != nil && err.Error() != wantErr.Error() {
				t.Errorf("%s, %s: %v, a new address %v", name, kind, err, wantErr)
			}
			if got.runs != want.runs || len(got.waits) != len(want.waits) {
				t.Errorf("%s, %s: %+v, a new address %+v", name, kind, got, want)
			}
			if wantErr == nil {
				h.steady(name+", "+kind, got)
			}
		}
	}
}

func TestSignUp_ControlCharacterInName_DB(t *testing.T) {
	h := newSteadyHarness(t)
	addresses := h.addresses()
	for _, name := range []string{"a\x00b", "\x00", "a\nb", "a\x1b[1mb", "a\u0085b"} {
		for kind, address := range addresses {
			h.take()
			if _, err := h.register(address, wrongPassword, name); !errors.Is(err, shared.ErrValidation) {
				t.Errorf("%q, %s: %v, want a validation error", name, kind, err)
			}
			if w := h.take(); w.runs != 0 {
				t.Errorf("%q, %s: refused after %d bcrypt runs, want before", name, kind, w.runs)
			}
		}
	}
}

// meetingUsers lets n sign-ups pass the account lookup only together, so all of
// them find the address free.
type meetingUsers struct {
	userdom.SignInAccounts
	met sync.WaitGroup
}

func (m *meetingUsers) GetByEmail(ctx context.Context, email string) (*userdom.User, error) {
	u, err := m.SignInAccounts.GetByEmail(ctx, email)
	m.met.Done()
	m.met.Wait()
	return u, err
}

func TestSignUp_AtTheSameMoment_DB(t *testing.T) {
	const n = 4
	h := newLockoutHarness(t)
	h.svc.passwordHasher = password.New(password.WithCost(4))
	h.svc.signupPolicy = signupdom.Static{Mode: signupdom.ModeSelfService, Accounts: signupdom.AccountsOpen}
	users := &meetingUsers{SignInAccounts: h.svc.userRepo}
	users.met.Add(n)
	h.svc.userRepo = users
	address := "same-" + uniqueSuffix() + "@lock.example"
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE email = $1`, address) })

	results, errs := make([]*RegisterResult, n), make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			results[i], errs[i] = h.svc.Register(context.Background(), RegisterInput{Email: address, Password: wrongPassword, Name: "Person"})
		})
	}
	wg.Wait()
	made := 0
	for i, r := range results {
		if errs[i] != nil {
			t.Fatalf("sign-up %d: %v", i, errs[i])
		}
		if r.RequiresVerification != results[0].RequiresVerification {
			t.Error("the sign-ups do not agree on the verification")
		}
		if r.User != nil {
			made++
			continue
		}
		// Neither a verification link nor a set-password link: the sign-up
		// that made the account sends the one mail.
		if !r.EmailExisted || r.ExistingUnverified || r.VerificationToken != "" {
			t.Errorf("a sign-up that came second: %+v, want the answer for an existing address and no mail", r)
		}
	}
	if made != 1 {
		t.Errorf("%d accounts reported, want 1", made)
	}
}
