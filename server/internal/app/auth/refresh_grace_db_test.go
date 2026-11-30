package auth

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The refresh-token rotation grace against the real stores (users, tenants,
// memberships, sessions, refresh_tokens, audit_logs). Parallel refreshes of
// one token by the same client share one successor; every other reuse still
// ends the session and is audited.
func TestRefreshRotationGrace_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer sqlDB.Close()
	if err := sqlDB.Ping(); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	db := &postgres.DB{DB: sqlDB}
	ctx := context.Background()

	users := postgres.NewUserRepository(db)
	sessions := postgres.NewSessionRepository(sqlDB)
	tenants := postgres.NewTenantRepository(db)
	tokens := postgres.NewRefreshTokenRepository(sqlDB)
	auditSvc := auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop())

	newService := func(grace time.Duration) *AuthService {
		cfg := config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
			RefreshTokenDuration: time.Hour, SessionDuration: time.Hour, RefreshReuseGrace: grace}
		return NewAuthService(users, sessions, tokens, tenants, auditSvc, cfg, logger.NewNop())
	}

	newMember := func(t *testing.T) (*userdom.User, string) {
		t.Helper()
		u, err := userdom.NewLocalUser("grace-"+shared.NewID().String()+"@example.com", "G", "x")
		if err != nil {
			t.Fatal(err)
		}
		u.VerifyEmail()
		if err := users.Create(ctx, u); err != nil {
			t.Fatalf("create user: %v", err)
		}
		tn, err := tenantdom.NewTenant("Grace org", "grace-"+shared.NewID().String()[24:], u.ID().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := tenants.Create(ctx, tn); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
		ms, err := tenantdom.NewMembership(u.ID(), tn.ID(), tenantdom.Role("member"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tenants.CreateMembership(ctx, ms); err != nil {
			t.Fatalf("create membership: %v", err)
		}
		t.Cleanup(func() {
			_, _ = sqlDB.Exec(`DELETE FROM audit_logs WHERE actor_id = $1`, u.ID().String())
			_, _ = sqlDB.Exec(`DELETE FROM refresh_tokens WHERE user_id = $1`, u.ID().String())
			_, _ = sqlDB.Exec(`DELETE FROM sessions WHERE user_id = $1`, u.ID().String())
			_, _ = sqlDB.Exec(`DELETE FROM tenant_members WHERE user_id = $1`, u.ID().String())
			_, _ = sqlDB.Exec(`DELETE FROM tenants WHERE id = $1`, tn.ID().String())
			_, _ = sqlDB.Exec(`DELETE FROM users WHERE id = $1`, u.ID().String())
		})
		return u, tn.ID().String()
	}

	// signIn opens a session and stores its first refresh token.
	signIn := func(t *testing.T, svc *AuthService, u *userdom.User) (sid shared.ID, rt string) {
		t.Helper()
		sid = shared.NewID()
		s, err := sessiondom.NewWithID(sid, u.ID(), "tok-"+sid.String(), "127.0.0.1", "test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := sessions.Create(ctx, s); err != nil {
			t.Fatalf("create session: %v", err)
		}
		rt, _, err = svc.tokenGenerator.GenerateGlobalRefreshToken(u.ID().String(), u.Email(), u.Name(), sid.String())
		if err != nil {
			t.Fatal(err)
		}
		row, err := sessiondom.NewRefreshToken(u.ID(), sid, rt, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := tokens.Create(ctx, row); err != nil {
			t.Fatalf("create refresh token: %v", err)
		}
		return sid, rt
	}

	// The browser's binding secret (X-Refresh-Client-Binding); refreshAs and
	// exchangeAs present another one, or none.
	const binding = "b1nd1ngb1nd1ngb1nd1ngb1nd1ngb1nd1ngb1nd1ng"
	refreshAs := func(svc *AuthService, rt, tenantID, ua, bind string) (*RefreshTokenResult, error) {
		return svc.RefreshToken(ctx, RefreshTokenInput{RefreshToken: rt, TenantID: tenantID, UserAgent: ua, ClientBinding: bind})
	}
	refresh := func(svc *AuthService, rt, tenantID, ua string) (*RefreshTokenResult, error) {
		return refreshAs(svc, rt, tenantID, ua, binding)
	}
	sessionActive := func(t *testing.T, sid shared.ID) bool {
		t.Helper()
		s, err := sessions.GetByID(ctx, sid)
		if err != nil {
			t.Fatalf("get session: %v", err)
		}
		return s.IsActive()
	}
	reuseAudits := func(t *testing.T, sid shared.ID) int {
		t.Helper()
		var n int
		if err := sqlDB.QueryRow(`SELECT count(*) FROM audit_logs
			WHERE action = 'auth.session_revoked' AND session_id = $1
			  AND metadata->>'reason' = 'refresh_token_reuse'`, sid.String()).Scan(&n); err != nil {
			t.Fatalf("count audits: %v", err)
		}
		return n
	}
	familySize := func(t *testing.T, sid shared.ID) int {
		t.Helper()
		var n int
		if err := sqlDB.QueryRow(`SELECT count(*) FROM refresh_tokens WHERE session_id = $1`, sid.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const ua = "node"

	t.Run("parallel refreshes within the grace share one successor", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)

		const n = 8
		results := make([]*RefreshTokenResult, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i], errs[i] = refresh(svc, rt, tid, ua)
			}()
		}
		wg.Wait()
		for i := range n {
			if errs[i] != nil {
				t.Fatalf("refresh %d: %v", i, errs[i])
			}
			if results[i].RefreshToken != results[0].RefreshToken {
				t.Fatalf("refresh %d got a different successor: the family forked", i)
			}
			if results[i].AccessToken == "" || results[i].TenantID != tid {
				t.Fatalf("refresh %d: missing or mis-scoped access token", i)
			}
		}
		if got := familySize(t, sid); got != 2 {
			t.Fatalf("want the presented token and one successor, got %d rows", got)
		}
		if !sessionActive(t, sid) || reuseAudits(t, sid) != 0 {
			t.Fatal("parallel refreshes of one client must not end the session")
		}

		// The successor rotates normally; the chain continues.
		next, err := refresh(svc, results[0].RefreshToken, tid, ua)
		if err != nil {
			t.Fatalf("successor refresh: %v", err)
		}
		if next.RefreshToken == results[0].RefreshToken {
			t.Fatal("the successor must rotate")
		}

		// The original token is now two rotations old: no grace, the session
		// ends and the reuse is audited.
		if _, err := refresh(svc, rt, tid, ua); !errors.Is(err, sessiondom.ErrRefreshTokenUsed) {
			t.Fatalf("older token: want ErrRefreshTokenUsed, got %v", err)
		}
		if sessionActive(t, sid) {
			t.Fatal("an older token must end the session")
		}
		if reuseAudits(t, sid) != 1 {
			t.Fatal("the reuse must be audited once")
		}
		if _, err := refresh(svc, next.RefreshToken, tid, ua); err == nil {
			t.Fatal("after the reuse every token of the session is revoked")
		}
	})

	t.Run("after the grace the replaced token ends the session", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := refresh(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if _, err := sqlDB.Exec(`UPDATE refresh_tokens SET used_at = NOW() - interval '31 seconds'
			WHERE session_id = $1 AND used_at IS NOT NULL`, sid.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := refresh(svc, rt, tid, ua); !errors.Is(err, sessiondom.ErrRefreshTokenUsed) {
			t.Fatalf("want ErrRefreshTokenUsed, got %v", err)
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("a reuse after the grace must end the session and be audited")
		}
	})

	t.Run("another client within the grace ends the session", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sidA, rtA := signIn(t, svc, u)
		sidB, _ := signIn(t, svc, u)
		if _, err := refresh(svc, rtA, tid, ua); err != nil {
			t.Fatal(err)
		}
		if _, err := refresh(svc, rtA, tid, "curl/8.0"); !errors.Is(err, sessiondom.ErrRefreshTokenUsed) {
			t.Fatalf("want ErrRefreshTokenUsed, got %v", err)
		}
		if sessionActive(t, sidA) || reuseAudits(t, sidA) != 1 {
			t.Fatal("a different client must end the session and be audited")
		}
		// The user's other session is untouched.
		if !sessionActive(t, sidB) || reuseAudits(t, sidB) != 0 {
			t.Fatal("a reuse in one session must not end another session")
		}
	})

	// A copied refresh token replayed with the browser's user agent (anyone
	// can guess it) but without the browser's binding secret is a reuse.
	for _, bind := range []string{"", "0therb1nd1ng0therb1nd1ng0therb1nd1ng0ther"} {
		t.Run("same user agent without the binding ends the session ("+map[bool]string{true: "none", false: "other"}[bind == ""]+")", func(t *testing.T) {
			svc := newService(30 * time.Second)
			u, tid := newMember(t)
			sid, rt := signIn(t, svc, u)
			if _, err := refresh(svc, rt, tid, ua); err != nil {
				t.Fatal(err)
			}
			if _, err := refreshAs(svc, rt, tid, ua, bind); !errors.Is(err, sessiondom.ErrRefreshTokenUsed) {
				t.Fatalf("want ErrRefreshTokenUsed, got %v", err)
			}
			if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
				t.Fatal("a replay without the binding must end the session and be audited")
			}
		})
	}

	t.Run("a rotation without a binding gives no grace", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := refreshAs(svc, rt, tid, ua, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := refreshAs(svc, rt, tid, ua, ""); !errors.Is(err, sessiondom.ErrRefreshTokenUsed) {
			t.Fatalf("want ErrRefreshTokenUsed, got %v", err)
		}
		if sessionActive(t, sid) {
			t.Fatal("without a binding every re-presented token ends the session")
		}
	})

	t.Run("a successor of another session never qualifies", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sidA, rtA := signIn(t, svc, u)
		sidB, rtB := signIn(t, svc, u)
		if _, err := refresh(svc, rtA, tid, ua); err != nil {
			t.Fatal(err)
		}
		if _, err := refresh(svc, rtB, tid, ua); err != nil {
			t.Fatal(err)
		}
		// Point A's rotation record at B's live successor.
		if _, err := sqlDB.Exec(`UPDATE refresh_tokens SET successor_id =
				(SELECT id FROM refresh_tokens WHERE session_id = $2 AND used_at IS NULL)
			WHERE session_id = $1 AND used_at IS NOT NULL`, sidA.String(), sidB.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := refresh(svc, rtA, tid, ua); !errors.Is(err, sessiondom.ErrRefreshTokenUsed) {
			t.Fatalf("want ErrRefreshTokenUsed, got %v", err)
		}
		if sessionActive(t, sidA) {
			t.Fatal("session A must end")
		}
		if !sessionActive(t, sidB) {
			t.Fatal("session B must stay")
		}
	})

	t.Run("the grace never scopes a token to an organization the user is not in", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		_, otherTenant := newMember(t) // an organization u is not a member of
		sid, rt := signIn(t, svc, u)
		first, err := refresh(svc, rt, tid, ua)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := refresh(svc, rt, otherTenant, ua); !errors.Is(err, ErrTenantAccessDenied) {
			t.Fatalf("want ErrTenantAccessDenied, got %v", err)
		}
		// A refusal is not a reuse: the session and the successor stay.
		if !sessionActive(t, sid) {
			t.Fatal("a refused organization must not end the session")
		}
		again, err := refresh(svc, rt, tid, ua)
		if err != nil || again.RefreshToken != first.RefreshToken {
			t.Fatalf("the grace must still hand out the same successor, err=%v", err)
		}
	})

	t.Run("grace off: the race loser ends the session", func(t *testing.T) {
		svc := newService(0)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := refresh(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if _, err := refresh(svc, rt, tid, ua); !errors.Is(err, sessiondom.ErrRefreshTokenUsed) {
			t.Fatalf("want ErrRefreshTokenUsed, got %v", err)
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("with the grace off any reuse ends the session")
		}
	})

	t.Run("a revoked session gets no grace", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := refresh(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if err := svc.Logout(ctx, sid.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := refresh(svc, rt, tid, ua); err == nil {
			t.Fatal("a signed-out session must not be refreshed through the grace")
		}
	})

	// /auth/token (ExchangeToken) has the same grace: two tabs of one browser
	// opening two organizations at once, or a tab that missed a rotation.
	exchangeAs := func(svc *AuthService, rt, tenantID, ua, bind string) (*ExchangeTokenResult, error) {
		return svc.ExchangeToken(ctx, ExchangeTokenInput{RefreshToken: rt, TenantID: tenantID, UserAgent: ua, ClientBinding: bind})
	}
	exchange := func(svc *AuthService, rt, tenantID, ua string) (*ExchangeTokenResult, error) {
		return exchangeAs(svc, rt, tenantID, ua, binding)
	}
	isReuse := func(err error) bool {
		return errors.Is(err, sessiondom.ErrRefreshTokenUsed) || errors.Is(err, sessiondom.ErrRefreshTokenRevoked)
	}
	// secondOrg makes u a member of one more organization.
	secondOrg := func(t *testing.T, u *userdom.User) string {
		t.Helper()
		tn, err := tenantdom.NewTenant("Grace org 2", "grace2-"+shared.NewID().String()[24:], u.ID().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := tenants.Create(ctx, tn); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
		ms, err := tenantdom.NewMembership(u.ID(), tn.ID(), tenantdom.Role("member"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tenants.CreateMembership(ctx, ms); err != nil {
			t.Fatalf("create membership: %v", err)
		}
		t.Cleanup(func() {
			_, _ = sqlDB.ExecContext(ctx, `DELETE FROM tenant_members WHERE tenant_id = $1`, tn.ID().String())
			_, _ = sqlDB.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tn.ID().String())
		})
		return tn.ID().String()
	}

	t.Run("exchange: two tabs open two organizations at once and share one successor", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tidA := newMember(t)
		tidB := secondOrg(t, u)
		sid, rt := signIn(t, svc, u)

		var ra, rb *ExchangeTokenResult
		var ea, eb error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); ra, ea = exchange(svc, rt, tidA, ua) }()
		go func() { defer wg.Done(); rb, eb = exchange(svc, rt, tidB, ua) }()
		wg.Wait()
		if ea != nil || eb != nil {
			t.Fatalf("parallel exchanges: %v / %v", ea, eb)
		}
		if ra.RefreshToken != rb.RefreshToken {
			t.Fatal("the two tabs got different successors: the family forked")
		}
		if ra.TenantID != tidA || rb.TenantID != tidB {
			t.Fatal("each tab must get a token for the organization it asked for")
		}
		if familySize(t, sid) != 2 || !sessionActive(t, sid) || reuseAudits(t, sid) != 0 {
			t.Fatal("two tabs of one client must not end the session")
		}
		if _, err := exchange(svc, ra.RefreshToken, tidA, ua); err != nil {
			t.Fatalf("the successor must rotate normally: %v", err)
		}
	})

	t.Run("exchange: a stale tab gets the successor once; an older token ends the session", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		first, err := exchange(svc, rt, tid, ua)
		if err != nil {
			t.Fatal(err)
		}
		stale, err := exchange(svc, rt, tid, ua)
		if err != nil || stale.RefreshToken != first.RefreshToken {
			t.Fatalf("the stale tab must get the same successor, err=%v", err)
		}
		next, err := exchange(svc, first.RefreshToken, tid, ua)
		if err != nil || next.RefreshToken == first.RefreshToken {
			t.Fatalf("the successor must rotate, err=%v", err)
		}
		// rt is now two rotations old: a real reuse.
		if _, err := exchange(svc, rt, tid, ua); !isReuse(err) {
			t.Fatalf("an older token: want a reuse refusal, got %v", err)
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("a token reused after its successor rotated must end the session and be audited")
		}
		if _, err := exchange(svc, next.RefreshToken, tid, ua); err == nil {
			t.Fatal("after the reuse every token of the session is revoked")
		}
	})

	t.Run("exchange: after the grace the replaced token ends the session", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := exchange(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if _, err := sqlDB.ExecContext(ctx, `UPDATE refresh_tokens SET used_at = NOW() - interval '31 seconds'
			WHERE session_id = $1 AND used_at IS NOT NULL`, sid.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := exchange(svc, rt, tid, ua); !isReuse(err) {
			t.Fatalf("want a reuse refusal, got %v", err)
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("a reuse after the grace must end the session and be audited")
		}
	})

	t.Run("exchange: another client within the grace ends the session", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := exchange(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if _, err := exchange(svc, rt, tid, "curl/8.0"); !isReuse(err) {
			t.Fatalf("want a reuse refusal, got %v", err)
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("a different client must end the session and be audited")
		}
	})

	t.Run("exchange: same user agent without the binding ends the session", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := exchange(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if _, err := exchangeAs(svc, rt, tid, ua, ""); !isReuse(err) {
			t.Fatalf("want a reuse refusal, got %v", err)
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("a replay without the binding must end the session and be audited")
		}
	})

	t.Run("exchange: the grace is at most ExchangeReuseGraceMax even when refresh allows more", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := exchange(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		// Inside the 30 s refresh grace, outside the exchange window.
		if _, err := sqlDB.ExecContext(ctx, `UPDATE refresh_tokens SET used_at = NOW() - make_interval(secs => $2)
			WHERE session_id = $1 AND used_at IS NOT NULL`, sid.String(), (ExchangeReuseGraceMax + 2*time.Second).Seconds()); err != nil {
			t.Fatal(err)
		}
		if _, err := exchange(svc, rt, tid, ua); !isReuse(err) {
			t.Fatalf("want a reuse refusal, got %v", err)
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("an exchange after its window must end the session and be audited")
		}
	})

	t.Run("exchange: a token rotated by a refresh is re-presented at the exchange", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		r, err := refresh(svc, rt, tid, ua)
		if err != nil {
			t.Fatal(err)
		}
		ex, err := exchange(svc, rt, tid, ua)
		if err != nil || ex.RefreshToken != r.RefreshToken {
			t.Fatalf("the exchange must hand out the refresh's successor, err=%v", err)
		}
		if !sessionActive(t, sid) || reuseAudits(t, sid) != 0 {
			t.Fatal("the session must stay")
		}
	})

	t.Run("exchange: grace off, a stale tab ends the session", func(t *testing.T) {
		svc := newService(0)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := exchange(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if _, err := exchange(svc, rt, tid, ua); !isReuse(err) {
			t.Fatalf("want a reuse refusal, got %v", err)
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("with the grace off any reuse ends the session")
		}
	})

	// A grace hand-out is audited (auth.refresh_grace), for both calls.
	graceAudits := func(t *testing.T, sid shared.ID, flow string) int {
		t.Helper()
		var n int
		if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs
			WHERE action = 'auth.refresh_grace' AND session_id = $1
			  AND metadata->>'flow' = $2 AND severity = 'low'`, sid.String(), flow).Scan(&n); err != nil {
			t.Fatalf("count grace audits: %v", err)
		}
		return n
	}
	t.Run("refresh: a grace hand-out is audited, a normal rotation is not", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := refresh(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if graceAudits(t, sid, "refresh") != 0 {
			t.Fatal("a normal rotation must not be audited as a grace hand-out")
		}
		if _, err := refresh(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if got := graceAudits(t, sid, "refresh"); got != 1 {
			t.Fatalf("grace audits = %d, want 1", got)
		}
	})
	t.Run("exchange: a grace hand-out is audited", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, tid := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := exchange(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if _, err := exchange(svc, rt, tid, ua); err != nil {
			t.Fatal(err)
		}
		if got := graceAudits(t, sid, "token_exchange"); got != 1 {
			t.Fatalf("grace audits = %d, want 1", got)
		}
	})

	// The membership is checked before the organization's status: a session
	// cannot learn whether an organization it is not in is suspended.
	t.Run("refresh: a non-member of a suspended organization gets access denied", func(t *testing.T) {
		svc := newService(30 * time.Second)
		svc.SetOrganizationGate(&suspendedGate{})
		u, _ := newMember(t)
		_, otherTenant := newMember(t) // u is not a member
		sid, rt := signIn(t, svc, u)
		if _, err := refresh(svc, rt, otherTenant, ua); !errors.Is(err, ErrTenantAccessDenied) {
			t.Fatalf("want ErrTenantAccessDenied, got %v", err)
		}
		if !sessionActive(t, sid) {
			t.Fatal("a refused organization must not end the session")
		}
	})
	t.Run("refresh: a member of a suspended organization still hears it is suspended", func(t *testing.T) {
		svc := newService(30 * time.Second)
		svc.SetOrganizationGate(&suspendedGate{})
		u, tid := newMember(t)
		_, rt := signIn(t, svc, u)
		if _, err := refresh(svc, rt, tid, ua); !errors.Is(err, tenantdom.ErrOrganizationSuspended) {
			t.Fatalf("want ErrOrganizationSuspended, got %v", err)
		}
	})

	// The account-only token (/auth/account-token) is the refresh of a
	// session without an organization's token: the same grace applies.
	accountAs := func(svc *AuthService, rt, bind string) (*AccountTokenResult, error) {
		return svc.AccountToken(ctx, AccountTokenInput{RefreshToken: rt, UserAgent: ua, ClientBinding: bind})
	}

	t.Run("account token: parallel calls of one client share one successor", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, _ := newMember(t)
		sid, rt := signIn(t, svc, u)

		const n = 8
		results := make([]*AccountTokenResult, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i], errs[i] = accountAs(svc, rt, binding)
			}()
		}
		wg.Wait()
		for i := range n {
			if errs[i] != nil {
				t.Fatalf("account token %d: %v", i, errs[i])
			}
			if results[i].RefreshToken != results[0].RefreshToken || results[i].AccessToken == "" {
				t.Fatalf("account token %d: the family forked or no access token", i)
			}
		}
		if got := familySize(t, sid); got != 2 {
			t.Fatalf("want the presented token and one successor, got %d rows", got)
		}
		if !sessionActive(t, sid) || reuseAudits(t, sid) != 0 {
			t.Fatal("parallel account-token calls of one client must not end the session")
		}
		// The chain continues from the successor.
		next, err := accountAs(svc, results[0].RefreshToken, binding)
		if err != nil || next.RefreshToken == results[0].RefreshToken {
			t.Fatalf("successor: %v (rotated: %v)", err, err == nil && next.RefreshToken != results[0].RefreshToken)
		}
		// Two rotations old: no grace, the session ends.
		if _, err := accountAs(svc, rt, binding); !errors.Is(err, sessiondom.ErrRefreshTokenRevoked) && !errors.Is(err, sessiondom.ErrRefreshTokenUsed) {
			t.Fatalf("older token: want a reuse refusal, got %v", err)
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("a token two rotations old must end the session")
		}
	})

	t.Run("account token: reuse after the grace ends the session", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, _ := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := accountAs(svc, rt, binding); err != nil {
			t.Fatal(err)
		}
		_, _ = sqlDB.ExecContext(ctx, `UPDATE refresh_tokens SET used_at = used_at - interval '1 hour' WHERE session_id = $1 AND used_at IS NOT NULL`, sid.String())
		if _, err := accountAs(svc, rt, binding); err == nil {
			t.Fatal("a token re-presented after the grace minted again")
		}
		if sessionActive(t, sid) || reuseAudits(t, sid) != 1 {
			t.Fatal("reuse after the grace must end the session")
		}
	})

	t.Run("account token: another client gets no grace", func(t *testing.T) {
		svc := newService(30 * time.Second)
		u, _ := newMember(t)
		sid, rt := signIn(t, svc, u)
		if _, err := accountAs(svc, rt, binding); err != nil {
			t.Fatal(err)
		}
		if _, err := accountAs(svc, rt, ""); err == nil {
			t.Fatal("a copy without the client binding collected the successor")
		}
		if sessionActive(t, sid) {
			t.Fatal("reuse by another client must end the session")
		}
	})
}
