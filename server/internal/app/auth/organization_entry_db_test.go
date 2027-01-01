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
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// entryWorld is organizations and their members on the real stores.
type entryWorld struct {
	db    *sql.DB
	svc   *AuthService
	users *postgres.UserRepository
	orgs  *postgres.TenantRepository
	ctx   context.Context
}

func newEntryWorld(t *testing.T) *entryWorld {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	db := &postgres.DB{DB: sqlDB}
	w := &entryWorld{db: sqlDB, users: postgres.NewUserRepository(db), orgs: postgres.NewTenantRepository(db),
		ctx: httpsec.WithClientIP(context.Background(), "192.0.2.44")}
	cfg := config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
		RefreshTokenDuration: time.Hour, SessionDuration: time.Hour, RefreshReuseGrace: 30 * time.Second}
	w.svc = NewAuthService(w.users, postgres.NewSessionRepository(sqlDB), postgres.NewRefreshTokenRepository(sqlDB), w.orgs,
		auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop()), cfg, logger.NewNop())
	w.svc.SetEntryMarks(postgres.NewSessionOrganizationMarks(sqlDB))
	return w
}

func (w *entryWorld) person(t *testing.T) *userdom.User {
	t.Helper()
	u, err := userdom.NewLocalUser("entry-"+shared.NewID().String()+"@example.com", "Entry", "x")
	if err != nil {
		t.Fatal(err)
	}
	u.VerifyEmail()
	if err := w.users.Create(w.ctx, u); err != nil {
		t.Fatalf("create user: %v", err)
	}
	t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM audit_logs WHERE actor_id = $1`, `DELETE FROM refresh_tokens WHERE user_id = $1`,
			`DELETE FROM sessions WHERE user_id = $1`, `DELETE FROM tenant_members WHERE user_id = $1`, `DELETE FROM users WHERE id = $1`} {
			_, _ = w.db.ExecContext(w.ctx, q, u.ID().String())
		}
	})
	return u
}

// organization is a new organization that the first member created.
func (w *entryWorld) organization(t *testing.T, requireSSO bool, members ...*userdom.User) string {
	t.Helper()
	org, err := tenantdom.NewTenant("Entry org", "entry-"+shared.NewID().String()[24:], members[0].ID().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := w.orgs.Create(w.ctx, org); err != nil {
		t.Fatalf("create organization: %v", err)
	}
	t.Cleanup(func() { _, _ = w.db.ExecContext(w.ctx, `DELETE FROM tenants WHERE id = $1`, org.ID().String()) })
	w.requireSSO(t, org.ID().String(), requireSSO)
	for _, u := range members {
		m, err := tenantdom.NewMembership(u.ID(), org.ID(), tenantdom.RoleMember, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.orgs.CreateMembership(w.ctx, m); err != nil {
			t.Fatalf("create membership: %v", err)
		}
	}
	return org.ID().String()
}

func (w *entryWorld) requireSSO(t *testing.T, orgID string, on bool) {
	t.Helper()
	if _, err := w.db.ExecContext(w.ctx, `UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'), '{security}',
		COALESCE(settings->'security', '{}') || jsonb_build_object('sso_enforced', $2::boolean)) WHERE id = $1`, orgID, on); err != nil {
		t.Fatalf("save the organization's sign-in rule: %v", err)
	}
}

func (w *entryWorld) signIn(t *testing.T, u *userdom.User) (sessionID, refreshToken string) {
	t.Helper()
	sid := shared.NewID()
	s, err := sessiondom.NewWithID(sid, u.ID(), "tok-"+sid.String(), "198.51.100.1", "Test browser", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.svc.sessionRepo.Create(w.ctx, s); err != nil {
		t.Fatalf("create session: %v", err)
	}
	rt, _, err := w.svc.tokenGenerator.GenerateGlobalRefreshToken(u.ID().String(), u.Email(), u.Name(), sid.String())
	if err != nil {
		t.Fatal(err)
	}
	row, err := sessiondom.NewRefreshToken(u.ID(), sid, rt, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.svc.refreshTokenRepo.Create(w.ctx, row); err != nil {
		t.Fatalf("create refresh token: %v", err)
	}
	return sid.String(), rt
}

const entryBinding = "b1nd1ngb1nd1ngb1nd1ngb1nd1ngb1nd1ngb1nd1ng"

func (w *entryWorld) exchange(rt, orgID string) (string, error) {
	res, err := w.svc.ExchangeToken(w.ctx, ExchangeTokenInput{RefreshToken: rt, TenantID: orgID, UserAgent: "Test browser", ClientBinding: entryBinding})
	if err != nil {
		return rt, err
	}
	return res.RefreshToken, nil
}

func (w *entryWorld) refresh(rt, orgID string) (string, error) {
	res, err := w.svc.RefreshToken(w.ctx, RefreshTokenInput{RefreshToken: rt, TenantID: orgID, UserAgent: "Test browser", ClientBinding: entryBinding})
	if err != nil {
		return rt, err
	}
	return res.RefreshToken, nil
}

// want checks how often an organization's log has the action for a session.
func (w *entryWorld) want(t *testing.T, what, action, orgID, sessionID string, want int) {
	t.Helper()
	var got int
	if err := w.db.QueryRowContext(w.ctx, `SELECT count(*) FROM audit_logs WHERE action = $1 AND tenant_id = $2 AND session_id = $3`,
		action, orgID, sessionID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("%s: %s entries = %d, want %d", what, action, got, want)
	}
}

const (
	entered = "organization.entered"
	refused = "organization.entry_refused"
)

// closedOrganizations is a platform that suspended every organization.
type closedOrganizations struct{}

func (closedOrganizations) CheckAccess(context.Context, shared.ID) error {
	return tenantdom.ErrOrganizationSuspended
}

// A session is told to each organization it enters once, however often it
// renews its token, and to no other organization.
func TestOrganizationEntered_OncePerSession(t *testing.T) {
	w := newEntryWorld(t)
	u := w.person(t)
	orgA, orgB := w.organization(t, false, u), w.organization(t, false, u)
	sid, rt := w.signIn(t, u)

	if _, err := w.svc.MembershipAdmission(w.ctx, u.ID().String(), sid); err != nil {
		t.Fatal(err)
	}
	w.want(t, "listing the memberships enters nothing", entered, orgA, sid, 0)

	rt, err := w.exchange(rt, orgA)
	if err != nil {
		t.Fatal(err)
	}
	w.want(t, "first entry", entered, orgA, sid, 1)
	w.want(t, "the other organization", entered, orgB, sid, 0)
	for range 3 {
		if rt, err = w.refresh(rt, orgA); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "after renewals", entered, orgA, sid, 1)

	// A request that names organization B in its address enters B too.
	for range 2 {
		if err := w.svc.CheckEntry(w.ctx, sid, u.ID().String(), orgB); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "a request to the other organization", entered, orgB, sid, 1)
	if _, err = w.exchange(rt, orgB); err != nil {
		t.Fatal(err)
	}
	w.want(t, "a token for it afterwards", entered, orgB, sid, 1)

	var email, ip, browser, method, resource string
	if err := w.db.QueryRowContext(w.ctx, `SELECT actor_email, host(actor_ip::inet), actor_agent, metadata->>'method', resource_id
		FROM audit_logs WHERE action = $1 AND tenant_id = $2 AND session_id = $3`, entered, orgA, sid).
		Scan(&email, &ip, &browser, &method, &resource); err != nil {
		t.Fatal(err)
	}
	if email != u.Email() || ip != "192.0.2.44" || browser != "Test browser" || method != "password" || resource != u.ID().String() {
		t.Fatalf("entry = %q %q %q %q %q", email, ip, browser, method, resource)
	}

	// Another sign-in is another entry; requests that arrive together are one.
	sid2, _ := w.signIn(t, u)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := w.svc.CheckEntry(w.ctx, sid2, u.ID().String(), orgA); err != nil {
				t.Errorf("parallel request: %v", err)
			}
		}()
	}
	wg.Wait()
	w.want(t, "the second session", entered, orgA, sid2, 1)
	w.want(t, "the first session", entered, orgA, sid, 1)
}

// A member whom the organization's own rule refuses is in its log, once for a
// reason; what somebody else tries is not.
func TestEntryRefused_OnlyForMembers(t *testing.T) {
	w := newEntryWorld(t)
	member, stranger := w.person(t), w.person(t)
	org := w.organization(t, true, member)
	home := w.organization(t, false, stranger)

	sid, rt := w.signIn(t, member)
	for range 2 {
		if _, err := w.exchange(rt, org); !errors.Is(err, ErrSSORequired) {
			t.Fatalf("exchange = %v, want ErrSSORequired", err)
		}
		if _, err := w.refresh(rt, org); !errors.Is(err, ErrSSORequired) {
			t.Fatalf("refresh = %v, want ErrSSORequired", err)
		}
		if err := w.svc.CheckEntry(w.ctx, sid, member.ID().String(), org); !errors.Is(err, ErrSSORequired) {
			t.Fatalf("request = %v, want ErrSSORequired", err)
		}
	}
	if _, err := w.svc.MembershipAdmission(w.ctx, member.ID().String(), sid); err != nil {
		t.Fatal(err)
	}
	w.want(t, "a refused member", refused, org, sid, 1)
	w.want(t, "a refused member did not enter", entered, org, sid, 0)
	var reason, result, severity string
	if err := w.db.QueryRowContext(w.ctx, `SELECT metadata->>'reason', result, severity FROM audit_logs WHERE action = $1 AND tenant_id = $2 AND session_id = $3`,
		refused, org, sid).Scan(&reason, &result, &severity); err != nil {
		t.Fatal(err)
	}
	if reason != "SSO_REQUIRED" || result != "denied" || severity != "medium" {
		t.Fatalf("refusal = %q %q %q", reason, result, severity)
	}

	strangerSession, strangerToken := w.signIn(t, stranger)
	if _, err := w.exchange(strangerToken, org); !errors.Is(err, ErrTenantAccessDenied) {
		t.Fatalf("a stranger's exchange = %v, want ErrTenantAccessDenied", err)
	}
	if _, err := w.refresh(strangerToken, org); !errors.Is(err, ErrTenantAccessDenied) {
		t.Fatalf("a stranger's refresh = %v, want ErrTenantAccessDenied", err)
	}
	if err := w.svc.CheckEntry(w.ctx, strangerSession, stranger.ID().String(), org); err == nil {
		t.Fatal("a stranger's request was let in")
	}
	var n int
	if err := w.db.QueryRowContext(w.ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND actor_id = $2`, org, stranger.ID().String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("the organization was told about a stranger %d times", n)
	}

	// A rule that no longer refuses lets the same session in.
	w.requireSSO(t, org, false)
	if _, err := w.exchange(rt, org); err != nil {
		t.Fatal(err)
	}
	w.want(t, "after the rule was lifted", entered, org, sid, 1)

	// A suspended organization is the platform's decision, not its own rule.
	sid2, rt2 := w.signIn(t, stranger)
	w.svc.SetOrganizationGate(closedOrganizations{})
	if _, err := w.exchange(rt2, home); err == nil {
		t.Fatal("entered a suspended organization")
	}
	w.want(t, "a suspended organization", refused, home, sid2, 0)
	w.want(t, "a suspended organization", entered, home, sid2, 0)
}

// An entry the log could not take is tried again at the next request, and
// never keeps the person out.
func TestOrganizationEntered_TriesAgainWhenTheLogFails(t *testing.T) {
	w := newEntryWorld(t)
	u := w.person(t)
	org := w.organization(t, false, u)
	sid, _ := w.signIn(t, u)

	good := w.svc.auditService
	closed, err := sql.Open("postgres", testdb.URL())
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	w.svc.auditService = auditapp.NewAuditService(postgres.NewAuditRepository(&postgres.DB{DB: closed}), logger.NewNop())
	if err := w.svc.CheckEntry(w.ctx, sid, u.ID().String(), org); err != nil {
		t.Fatalf("the log kept a person out: %v", err)
	}
	w.svc.auditService = good
	if err := w.svc.CheckEntry(w.ctx, sid, u.ID().String(), org); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the next request", entered, org, sid, 1)
}

// The log says how the person signed in without naming another organization.
func TestOrganizationEntered_SaysHowThePersonSignedIn(t *testing.T) {
	home, other := shared.NewID(), shared.NewID()
	for name, c := range map[string]struct {
		method sessiondom.AuthMethod
		issuer shared.ID
		want   string
	}{
		"password":                                 {sessiondom.AuthMethodPassword, shared.ID{}, "password"},
		"the organization's SAML connection":       {sessiondom.AuthMethodSAML, home, "saml"},
		"a social account":                         {sessiondom.AuthMethodSSO, shared.ID{}, "other"},
		"another organization's identity provider": {sessiondom.AuthMethodSAML, other, "other"},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := sessiondom.NewWithID(shared.NewID(), shared.NewID(), "tok", "198.51.100.1", "Test browser", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			s.SetAuthMethod(c.method)
			if !c.issuer.IsZero() {
				s.SetIDPTenant(c.issuer)
			}
			if got := (&AuthService{}).entryMethod(context.Background(), s, s.UserID(), home.String()); got != c.want {
				t.Fatalf("method = %q, want %q", got, c.want)
			}
		})
	}
}
