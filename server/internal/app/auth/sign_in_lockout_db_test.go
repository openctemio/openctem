package auth

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/password"
)

// Lockout and refused sign-ins on a real database
// (docs/specs/sign-in-with-the-right-password.md, R9 to R13).

// statementLog records the statements a connection runs, without arguments.
type statementLog struct {
	mu  sync.Mutex
	all []string
}

func (l *statementLog) add(q string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = append(l.all, strings.Join(strings.Fields(q), " "))
}

func (l *statementLog) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.all
	l.all = nil
	return out
}

type loggedConnector struct {
	driver.Connector
	log *statementLog
}

func (c loggedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return loggedConn{Conn: conn, log: c.log}, nil
}

type loggedConn struct {
	driver.Conn
	log *statementLog
}

func (c loggedConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.log.add(q)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c loggedConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.log.add(q)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c loggedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.log.add("BEGIN")
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

const (
	rightPassword = "Right-Horse-Battery-9"
	wrongPassword = "Wrong-Horse-Battery-9"
	harnessIP     = "203.0.113.7"
)

type lockoutHarness struct {
	t          *testing.T
	db         *sql.DB
	svc        *AuthService
	statements *statementLog
	logs       *bytes.Buffer
}

func newLockoutHarness(t *testing.T) *lockoutHarness {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	base, err := pq.NewConnector(dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	h := &lockoutHarness{t: t, statements: &statementLog{}, logs: &bytes.Buffer{}}
	h.db = sql.OpenDB(loggedConnector{Connector: base, log: h.statements})
	t.Cleanup(func() { _ = h.db.Close() })
	if err := h.db.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	db := &postgres.DB{DB: h.db}
	log := logger.New(logger.Config{Level: "info", Format: "json", Output: h.logs})
	cfg := config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
		RefreshTokenDuration: time.Hour, SessionDuration: time.Hour, PasswordResetDuration: time.Hour,
		PasswordMinLength: 8, MaxLoginAttempts: 5, LockoutDuration: 15 * time.Minute, MaxActiveSessions: 10}
	h.svc = NewAuthService(postgres.NewUserRepository(db), postgres.NewSessionRepository(h.db), postgres.NewRefreshTokenRepository(h.db),
		postgres.NewTenantRepository(db), auditapp.NewAuditService(postgres.NewAuditRepository(db), log), cfg, log)
	return h
}

func (h *lockoutHarness) exec(q string, args ...any) {
	h.t.Helper()
	if _, err := h.db.ExecContext(context.Background(), q, args...); err != nil {
		h.t.Fatalf("%s: %v", q, err)
	}
}

func (h *lockoutHarness) account() *userdom.User {
	h.t.Helper()
	hash, err := password.New(password.WithCost(4)).Hash(rightPassword)
	if err != nil {
		h.t.Fatal(err)
	}
	u, err := userdom.NewLocalUser("lockout-"+uniqueSuffix()+"@lock.example", "Lockout", hash)
	if err != nil {
		h.t.Fatal(err)
	}
	u.VerifyEmail()
	if err := h.svc.userRepo.Create(context.Background(), u); err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM refresh_tokens WHERE user_id = $1`, `DELETE FROM sessions WHERE user_id = $1`, `DELETE FROM users WHERE id = $1`} {
			_, _ = h.db.ExecContext(context.Background(), q, u.ID().String())
		}
	})
	return u
}

func (h *lockoutHarness) login(u *userdom.User, pw string) error {
	_, err := h.svc.Login(context.Background(), LoginInput{Email: u.Email(), Password: pw, IPAddress: harnessIP, UserAgent: "test"})
	return err
}

func (h *lockoutHarness) refuse(u *userdom.User, pw string) {
	h.t.Helper()
	if err := h.login(u, pw); !errors.Is(err, ErrInvalidCredentials) {
		h.t.Fatalf("sign-in: %v, want ErrInvalidCredentials", err)
	}
}

type lockState struct {
	Count      int
	Until      sql.NullTime
	LastFailed sql.NullTime
	Reason     sql.NullString
}

func (h *lockoutHarness) state(u *userdom.User) lockState {
	h.t.Helper()
	return h.door(u, userdom.DoorNetwork, h.svc.signInMAC("network", []byte(httpsec.NetworkKey(harnessIP))))
}

// own is the count of the person's own signed-in password checks.
func (h *lockoutHarness) own(u *userdom.User) lockState {
	h.t.Helper()
	return h.door(u, userdom.DoorSignedIn, h.svc.ownPlace(u.ID(), userdom.FailedLoginWrongPassword).door.Key)
}

// door is one count of the account; a count never written is zero.
func (h *lockoutHarness) door(u *userdom.User, kind string, key []byte) (s lockState) {
	h.t.Helper()
	err := h.db.QueryRowContext(context.Background(), `SELECT failures, locked_until, last_failed_at
		FROM sign_in_doors WHERE user_id = $1 AND kind = $2 AND door_key = $3`, u.ID().String(), kind, key).Scan(&s.Count, &s.Until, &s.LastFailed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		h.t.Fatal(err)
	}
	return s
}

// shared is the count all unknown places of the account share.
func (h *lockoutHarness) shared(u *userdom.User) (s lockState) {
	h.t.Helper()
	if err := h.db.QueryRowContext(context.Background(), `SELECT failed_login_attempts, locked_until, last_failed_login_at, last_failed_login_reason
		FROM users WHERE id = $1`, u.ID().String()).Scan(&s.Count, &s.Until, &s.LastFailed, &s.Reason); err != nil {
		h.t.Fatal(err)
	}
	return s
}

// elapse moves the account's pauses and last failures into the past, as if d
// had gone by without a failure.
func (h *lockoutHarness) elapse(u *userdom.User, d time.Duration) {
	h.t.Helper()
	h.exec(`UPDATE users SET locked_until = locked_until - make_interval(secs => $2),
		last_failed_login_at = last_failed_login_at - make_interval(secs => $2) WHERE id = $1`, u.ID().String(), d.Seconds())
	h.exec(`UPDATE sign_in_doors SET locked_until = locked_until - make_interval(secs => $2),
		last_failed_at = last_failed_at - make_interval(secs => $2) WHERE user_id = $1`, u.ID().String(), d.Seconds())
}

func (h *lockoutHarness) locked(u *userdom.User) bool {
	s := h.state(u)
	return s.Until.Valid && s.Until.Time.After(time.Now())
}

func about(t *testing.T, until sql.NullTime, want time.Duration) {
	t.Helper()
	if d := time.Until(until.Time); !until.Valid || d < want-time.Minute || d > want+time.Minute {
		t.Fatalf("locked for %v, want about %v", d, want)
	}
}

// Old mistakes go away after 24 quiet hours; each further lock takes one more
// day.
func TestSignInLockout_FailuresAge_DB(t *testing.T) {
	h := newLockoutHarness(t)

	t.Run("four mistakes and 24 quiet hours: one more does not lock", func(t *testing.T) {
		u := h.account()
		for range 4 {
			h.refuse(u, wrongPassword)
		}
		h.elapse(u, 24*time.Hour+time.Minute)
		h.refuse(u, wrongPassword)
		if s := h.state(u); s.Count != 1 || h.locked(u) {
			t.Fatalf("count %d, locked %v, want 1 and open", s.Count, h.locked(u))
		}
		if err := h.login(u, rightPassword); err != nil {
			t.Fatalf("the right password: %v", err)
		}
	})

	t.Run("after 23 quiet hours one more locks", func(t *testing.T) {
		u := h.account()
		for range 4 {
			h.refuse(u, wrongPassword)
		}
		h.elapse(u, 23*time.Hour)
		h.refuse(u, wrongPassword)
		if s := h.state(u); s.Count != 5 {
			t.Fatalf("count %d, want 5", s.Count)
		}
		about(t, h.state(u).Until, 15*time.Minute)
	})

	t.Run("two locks: a day after the second, one run of five still counts", func(t *testing.T) {
		u := h.account()
		for range 5 {
			h.refuse(u, wrongPassword)
		}
		h.elapse(u, 16*time.Minute)
		for range 5 {
			h.refuse(u, wrongPassword)
		}
		if s := h.state(u); s.Count != 10 {
			t.Fatalf("count %d, want 10", s.Count)
		}
		about(t, h.state(u).Until, 30*time.Minute)
		// 24 hours after the last failure, but not after the end of the lock.
		h.elapse(u, 24*time.Hour+10*time.Minute)
		h.refuse(u, wrongPassword)
		if s := h.state(u); s.Count != 11 {
			t.Fatalf("count %d, want 11: the quiet time starts at the end of the lock", s.Count)
		}
		h.elapse(u, 24*time.Hour+time.Minute)
		for i := range 4 {
			h.refuse(u, wrongPassword)
			if s := h.state(u); s.Count != 7+i {
				t.Fatalf("count %d, want %d", s.Count, 7+i)
			}
		}
		about(t, h.state(u).Until, 30*time.Minute)
	})

	t.Run("a wrong current password follows the same rule", func(t *testing.T) {
		u := h.account()
		change := func() {
			err := h.svc.ChangePassword(context.Background(), u.ID().String(), ChangePasswordInput{CurrentPassword: wrongPassword, NewPassword: "Other-Horse-Battery-9"})
			if !errors.Is(err, ErrPasswordMismatch) {
				t.Fatalf("change password: %v, want a mismatch", err)
			}
		}
		for range 4 {
			change()
		}
		h.elapse(u, 25*time.Hour)
		change()
		if got := h.own(u).Count; got != 1 {
			t.Fatalf("count %d, want 1", got)
		}
	})

	t.Run("a count of unknown age on an open account starts from zero", func(t *testing.T) {
		u := h.account()
		h.exec(`UPDATE users SET failed_login_attempts = 4 WHERE id = $1`, u.ID().String())
		h.refuse(u, wrongPassword)
		if s := h.shared(u); s.Count != 1 || s.Until.Valid {
			t.Fatalf("count %d, want 1", s.Count)
		}
	})
}

// A try during a lock changes nothing the person or a guesser could notice,
// and nothing the aging uses.
func TestSignInLockout_TriesDuringALock_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	for range 5 {
		h.refuse(u, wrongPassword)
	}
	before, beforeShared := h.state(u), h.shared(u)
	about(t, before.Until, 15*time.Minute)
	for i := range 10 {
		h.refuse(u, []string{wrongPassword, rightPassword}[i%2])
	}
	if after, shared := h.state(u), h.shared(u); !reflect.DeepEqual(after, before) || !reflect.DeepEqual(shared, beforeShared) {
		t.Fatalf("ten tries during the lock changed it: %+v, before %+v", after, before)
	}
	var refused, locked int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*), count(*) FILTER (WHERE metadata->>'reason' = 'account locked')
		FROM audit_logs WHERE action = 'auth.failed' AND actor_email = $1`, u.Email()).Scan(&refused, &locked); err != nil {
		t.Fatal(err)
	}
	if refused != 15 || locked != 10 {
		t.Fatalf("audit entries: %d refused, %d of them locked, want 15 and 10", refused, locked)
	}
	h.elapse(u, 16*time.Minute)
	if err := h.login(u, rightPassword); err != nil {
		t.Fatalf("the right password after the lock: %v", err)
	}
	if s := h.state(u); s.Count != 0 || s.Until.Valid {
		t.Fatalf("after a completed sign-in: %+v", s)
	}
}

// A wrong password, and any password from a paused place, run the same
// statements.
func TestSignInLockout_SameWorkForLockedAndWrong_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	h.refuse(u, wrongPassword) // warm up: nothing is prepared or read only once below
	run := func(pw string) []string {
		h.statements.take()
		h.refuse(u, pw)
		return h.statements.take()
	}
	open := run(wrongPassword)
	for pause, q := range map[string]string{
		"shared":  `UPDATE users SET locked_until = now() + interval '10 minutes' WHERE id = $1`,
		"network": `UPDATE sign_in_doors SET locked_until = now() + interval '10 minutes' WHERE user_id = $1`,
	} {
		h.exec(q, u.ID().String())
		before, beforeShared := h.state(u), h.shared(u)
		for name, pw := range map[string]string{"wrong": wrongPassword, "right": rightPassword} {
			if got := run(pw); !reflect.DeepEqual(got, open) {
				t.Errorf("%s pause, %s password runs other statements than a wrong password:\n%s\n---\n%s", pause, name, strings.Join(got, "\n"), strings.Join(open, "\n"))
			}
		}
		if after, shared := h.state(u), h.shared(u); !reflect.DeepEqual(after, before) || !reflect.DeepEqual(shared, beforeShared) {
			t.Errorf("%s pause: a try changed a count", pause)
		}
		h.elapse(u, 11*time.Minute)
	}
	t.Logf("statements of a refused sign-in:\n%s", strings.Join(open, "\n"))
}

// The service log names the reason and the account's id, never the address.
func TestRefusedSignIn_LogsTheReasonWithoutTheAddress_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	refusedLine := func() map[string]any {
		t.Helper()
		var found map[string]any
		for _, line := range strings.Split(strings.TrimSpace(h.logs.String()), "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil && m["reason"] != nil {
				if found != nil {
					t.Fatalf("more than one line gives a reason:\n%s", h.logs.String())
				}
				found = m
			}
		}
		if found == nil {
			t.Fatalf("no line gives a reason:\n%s", h.logs.String())
		}
		return found
	}
	try := func(email, pw string) map[string]any {
		t.Helper()
		h.logs.Reset()
		_, err := h.svc.Login(context.Background(), LoginInput{Email: email, Password: pw})
		if !errors.Is(err, ErrInvalidCredentials) || err.Error() != ErrInvalidCredentials.Error() {
			t.Fatalf("%v, want the wrong-password answer", err)
		}
		if strings.Contains(h.logs.String(), strings.Split(email, "@")[0]) {
			t.Fatalf("the address is in the log:\n%s", h.logs.String())
		}
		return refusedLine()
	}

	if m := try(u.Email(), wrongPassword); m["reason"] != "wrong_password" || m["user_id"] != u.ID().String() {
		t.Fatalf("wrong password: %v", m)
	}
	h.exec(`UPDATE users SET locked_until = now() + interval '10 minutes' WHERE id = $1`, u.ID().String())
	if m := try(u.Email(), rightPassword); m["reason"] != "account_locked" || m["user_id"] != u.ID().String() {
		t.Fatalf("locked account: %v", m)
	}
	if m := try(fmt.Sprintf("nobody-%s@lock.example", uniqueSuffix()), wrongPassword); m["reason"] != "unknown_account" || m["user_id"] != nil {
		t.Fatalf("unknown address: %v", m)
	}
}
