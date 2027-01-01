package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// Who counts where, on a real database
// (docs/specs/sign-in-with-the-right-password.md, "Who counts where").

const attackerIP = "198.51.100.1"

// from signs in from ip with the browser's cookie and returns the new cookie.
func (h *lockoutHarness) from(u *userdom.User, pw, ip, browser string) (string, error) {
	res, err := h.svc.Login(context.Background(), LoginInput{Email: u.Email(), Password: pw, IPAddress: ip, UserAgent: "test", DeviceToken: browser})
	if err != nil {
		return "", err
	}
	return res.DeviceToken, nil
}

func (h *lockoutHarness) accepts(u *userdom.User, ip, browser, what string) string {
	h.t.Helper()
	token, err := h.from(u, rightPassword, ip, browser)
	if err != nil {
		h.t.Fatalf("%s: %v, want signed in", what, err)
	}
	return token
}

func (h *lockoutHarness) refuses(u *userdom.User, pw, ip, browser, what string) {
	h.t.Helper()
	if _, err := h.from(u, pw, ip, browser); !errors.Is(err, ErrInvalidCredentials) {
		h.t.Fatalf("%s: %v, want ErrInvalidCredentials", what, err)
	}
}

// closeShared sends one wrong password from each of 25 unknown networks.
func (h *lockoutHarness) closeShared(u *userdom.User) {
	h.t.Helper()
	for i := range 25 {
		h.refuses(u, wrongPassword, fmt.Sprintf("10.9.%d.1", i), "", "wrong password from a new network")
	}
}

func (h *lockoutHarness) doors(u *userdom.User) (n int) {
	h.t.Helper()
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM sign_in_doors WHERE user_id = $1`, u.ID().String()).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// A pause on one place leaves a browser the person signed in on open.
func TestSignInPlaces_OnePlaceDoesNotStopAnother_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	browser := h.accepts(u, harnessIP, "", "first sign-in")
	for range 5 {
		h.refuses(u, wrongPassword, attackerIP, "", "wrong password")
	}
	h.refuses(u, rightPassword, attackerIP, "", "the right password from the paused place")
	h.accepts(u, "192.0.2.10", browser, "the known browser on another network")
}

// The count unknown places share closes unknown places only.
func TestSignInPlaces_SharedCountClosesUnknownPlacesOnly_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	browser := h.accepts(u, harnessIP, "", "first sign-in")
	h.closeShared(u)

	s := h.shared(u)
	if s.Count != 20 {
		t.Fatalf("shared count %d, want 20", s.Count)
	}
	about(t, s.Until, time.Hour)
	rows := h.doors(u)
	for i := range 10 {
		h.refuses(u, wrongPassword, fmt.Sprintf("10.8.%d.1", i), "", "another new network")
	}
	if got := h.doors(u); got != rows {
		t.Fatalf("counts grew from %d to %d rows while the shared count is paused", rows, got)
	}
	h.refuses(u, rightPassword, "192.0.2.50", "", "the right password from an unknown place")
	h.accepts(u, harnessIP, "", "the known network")
	h.accepts(u, "192.0.2.51", browser, "the known browser")
	if got := h.shared(u); got.Count != 20 || got.Until != s.Until {
		t.Fatalf("a sign-in at a known place changed the shared count: %+v", got)
	}
}

// The signed-in checks have their own count.
func TestSignInPlaces_SignedInChecksAreSeparate_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	h.accepts(u, harnessIP, "", "first sign-in")
	h.closeShared(u)

	change := func(current string) error {
		return h.svc.ChangePassword(context.Background(), u.ID().String(), ChangePasswordInput{CurrentPassword: current, NewPassword: "Other-Horse-Battery-9"})
	}
	for range 5 {
		if err := change(wrongPassword); !errors.Is(err, ErrPasswordMismatch) {
			t.Fatalf("wrong current password: %v", err)
		}
	}
	var locked *AccountLockedError
	if err := change(rightPassword); !errors.As(err, &locked) {
		t.Fatalf("after five wrong current passwords: %v, want paused", err)
	}
	h.accepts(u, harnessIP, "", "sign-in while the signed-in checks are paused")
	h.elapse(u, 16*time.Minute)
	if err := change(rightPassword); err != nil {
		t.Fatalf("change after the pause, unknown places still paused: %v", err)
	}
}

// One IPv6 /64 is one place; an IPv4-mapped address is its IPv4 address.
func TestSignInPlaces_Networks_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	for i := range 5 {
		h.refuses(u, wrongPassword, fmt.Sprintf("2001:db8:1:2::%d", i+1), "", "wrong password")
	}
	h.refuses(u, rightPassword, "2001:db8:1:2::99", "", "same /64")
	h.accepts(u, "2001:db8:1:3::1", "", "another /64")
	for range 5 {
		h.refuses(u, wrongPassword, "::ffff:198.51.100.7", "", "wrong password")
	}
	h.refuses(u, rightPassword, "198.51.100.7", "", "the same IPv4 address")
}

// Unknown address, wrong password and paused place run the same counting
// statements.
func TestSignInPlaces_SameCountingStatements_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	counting := func(email, pw string) []string {
		h.statements.take()
		if _, err := h.svc.Login(context.Background(), LoginInput{Email: email, Password: pw, IPAddress: attackerIP}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("sign-in: %v", err)
		}
		return slices.DeleteFunc(h.statements.take(), func(q string) bool {
			return !strings.HasPrefix(q, "INSERT INTO sign_in_doors") && !strings.HasPrefix(q, "UPDATE users")
		})
	}
	wrong := counting(u.Email(), wrongPassword)
	if len(wrong) != 2 {
		t.Fatalf("counting statements of a wrong password:\n%s", strings.Join(wrong, "\n"))
	}
	if got := counting("nobody-"+uniqueSuffix()+"@lock.example", wrongPassword); !reflect.DeepEqual(got, wrong) {
		t.Errorf("unknown address:\n%s", strings.Join(got, "\n"))
	}
	h.exec(`UPDATE users SET locked_until = now() + interval '10 minutes' WHERE id = $1`, u.ID().String())
	if got := counting(u.Email(), rightPassword); !reflect.DeepEqual(got, wrong) {
		t.Errorf("paused:\n%s", strings.Join(got, "\n"))
	}
}

type failingCount struct{ *postgres.UserRepository }

func (failingCount) TrySignIn(context.Context, shared.ID, userdom.DoorTry) (bool, error) {
	return false, errors.New("database is away")
}

// A try that cannot be counted is refused.
func TestSignInPlaces_UncountedTryIsRefused_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	h.svc.userRepo = failingCount{h.svc.userRepo.(*postgres.UserRepository)}
	h.refuses(u, rightPassword, harnessIP, "", "right password, count failing")
}

// An unlock and a new password end every pause; removing the account removes
// its counts; old counts are removed.
func TestSignInPlaces_Clearing_DB(t *testing.T) {
	h := newLockoutHarness(t)
	users := h.svc.userRepo.(*postgres.UserRepository)
	directory := postgres.NewPlatformUserDirectory(&postgres.DB{DB: h.db})
	ctx := context.Background()

	for name, clear := range map[string]func(*userdom.User) error{
		"unlock":       func(u *userdom.User) error { return directory.ClearLockout(ctx, u.ID()) },
		"new password": func(u *userdom.User) error { return users.UpdatePasswordHash(ctx, u.ID(), *u.PasswordHash()) },
	} {
		u := h.account()
		for range 5 {
			h.refuses(u, wrongPassword, attackerIP, "", "wrong password")
		}
		h.closeShared(u)
		if paused, err := directory.HasSignInPause(ctx, u.ID()); err != nil || !paused {
			t.Fatalf("%s: pause of one place: %v %v, want true", name, paused, err)
		}
		if err := clear(u); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		h.accepts(u, attackerIP, "", name+": the paused place")
		h.accepts(u, "192.0.2.60", "", name+": an unknown place")
	}

	u := h.account()
	h.refuses(u, wrongPassword, attackerIP, "", "wrong password")
	h.exec(`UPDATE sign_in_doors SET updated_at = now() - interval '91 days' WHERE user_id = $1`, u.ID().String())
	if _, err := users.DeleteStaleSignInDoors(ctx); err != nil {
		t.Fatal(err)
	}
	if n := h.doors(u); n != 0 {
		t.Fatalf("%d old counts left", n)
	}
	h.refuses(u, wrongPassword, attackerIP, "", "wrong password")
	h.exec(`DELETE FROM users WHERE id = $1`, u.ID().String())
	if n := h.doors(u); n != 0 {
		t.Fatalf("%d counts left after the account was removed", n)
	}
}

// The cookie counts only for its account, unchanged, not older than the last
// credential change and not older than KnownBrowserAge.
func TestKnownBrowserToken(t *testing.T) {
	s := &AuthService{signInKey: signInKey("test-secret-test-secret-test-secret!")}
	id := shared.NewID()
	token := s.browserToken("", id)
	if s.knownBrowser(token, id, nil) == nil {
		t.Fatal("the cookie just issued does not count")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, browserTokenVersion))
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		changed := slices.Clone(raw)
		changed[i] ^= 1
		if s.knownBrowser(browserTokenVersion+base64.RawURLEncoding.EncodeToString(changed), id, nil) != nil {
			t.Fatalf("a changed byte %d counts", i)
		}
	}
	if s.knownBrowser(token, shared.NewID(), nil) != nil {
		t.Fatal("another account's cookie counts")
	}
	later := time.Now().Add(time.Minute)
	if s.knownBrowser(token, id, &later) != nil {
		t.Fatal("a cookie older than the credential change counts")
	}
	if s.knownBrowser(s.browserTokenAt("", id, time.Now().Add(-KnownBrowserAge-time.Hour)), id, nil) != nil {
		t.Fatal("an old cookie counts")
	}
	for range KnownBrowserAccounts {
		token = s.browserToken(token, shared.NewID())
	}
	if got := len(browserEntries(token)); got != KnownBrowserAccounts {
		t.Fatalf("%d accounts remembered, want %d", got, KnownBrowserAccounts)
	}
	if s.knownBrowser(token, id, nil) != nil {
		t.Fatal("the oldest account is still remembered")
	}
}
