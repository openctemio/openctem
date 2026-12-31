package ownersso_test

import (
	"context"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/orgtrust"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	jwtSecret  = "test-secret-test-secret-test-secret!"
	binding    = "b1nd1ngb1nd1ngb1nd1ngb1nd1ngb1nd1ngb1nd1ng"
	homeDomain = "b.example"
)

// cells is what one kind of session can do at one moment.
type cells struct {
	alive, opensA, opensB, refreshes bool
}

// kind is one way a person signed in.
type kind struct {
	name       string
	user       shared.ID
	session    shared.ID
	token      string
	membership string // id of the membership of A, empty: not a member
}

type matrix struct {
	*world
	a, b     shared.ID
	x, y     shared.ID
	ownerA   shared.ID
	ownerAct string
	auth     *authapp.AuthService
	sessions sessiondom.Repository
	tokens   sessiondom.RefreshTokenRepository
	gen      *jwt.Generator
	kinds    []*kind
}

type trusts struct{ host, home shared.ID }

func (tr trusts) GetPair(_ context.Context, host, home shared.ID) (*orgtrust.Trust, error) {
	if host != tr.host || home != tr.home {
		return nil, orgtrust.ErrNotFound
	}
	return &orgtrust.Trust{ID: shared.NewID(), HostTenantID: host, HomeTenantID: home, HomeDomain: homeDomain,
		Status: orgtrust.StatusActive, Settings: orgtrust.DefaultSettings()}, nil
}

func (tr trusts) OwnerOfDomain(_ context.Context, domain string) (shared.ID, bool, error) {
	return tr.home, domain == homeDomain, nil
}

func newMatrix(t *testing.T) *matrix {
	t.Helper()
	w := newWorld(t)
	m := &matrix{world: w}
	m.a, m.b = w.organization("OrgA"), w.organization("OrgB")
	m.x, m.y = w.entra(m.a, directoryX, true), w.okta(m.a, true)
	bconn := w.entra(m.b, directoryX, true)

	saml := shared.NewID()
	w.exec(`INSERT INTO saml_providers (id, tenant_id, idp_entity_id, idp_sso_url, idp_certificate, enabled)
		VALUES ($1, $2, 'https://idp.example.com/entity', 'https://idp.example.com/sso', 'certificate', true)`,
		saml.String(), m.a.String())

	owner := w.owner(m.a)
	m.ownerA, m.ownerAct = owner.UserID, owner.SessionID

	log := logger.NewNop()
	m.sessions = postgres.NewSessionRepository(w.sql)
	m.tokens = postgres.NewRefreshTokenRepository(w.sql)
	cfg := config.AuthConfig{JWTSecret: jwtSecret, AccessTokenDuration: time.Minute,
		RefreshTokenDuration: time.Hour, SessionDuration: time.Hour}
	m.auth = authapp.NewAuthService(postgres.NewUserRepository(w.db), m.sessions, m.tokens,
		postgres.NewTenantRepository(w.db),
		auditapp.NewAuditService(postgres.NewAuditRepository(w.db), log), cfg, log)
	m.auth.SetHomeRealm(trusts{host: m.a, home: m.b}, trusts{host: m.a, home: m.b})
	m.gen = jwt.NewGenerator(jwt.TokenConfig{Secret: jwtSecret, AccessTokenDuration: time.Minute, RefreshTokenDuration: time.Hour})

	both := []shared.ID{m.a, m.b}
	none := shared.ID{}
	m.add("password", both, sessiondom.AuthMethodPassword, none, none)
	m.add("social", both, sessiondom.AuthMethodSSO, none, none)
	m.add("A's provider through X", both, sessiondom.AuthMethodSSO, m.a, m.x)
	m.add("A's provider through Y", both, sessiondom.AuthMethodSSO, m.a, m.y)
	m.add("A's provider, no recorded connection", both, sessiondom.AuthMethodSSO, m.a, none)
	m.add("A's SAML", both, sessiondom.AuthMethodSAML, m.a, saml)
	m.addTrusted("B's session that opens A by trust", bconn)
	m.add("B's own provider", both, sessiondom.AuthMethodSSO, m.b, bconn)
	m.add("only in A", []shared.ID{m.a}, sessiondom.AuthMethodPassword, none, none)
	return m
}

func (m *matrix) membershipOf(userID, tenantID shared.ID) string {
	m.t.Helper()
	var id string
	if err := m.sql.QueryRowContext(context.Background(), `SELECT id FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`,
		userID.String(), tenantID.String()).Scan(&id); err != nil {
		m.t.Fatal(err)
	}
	return id
}

func (m *matrix) add(name string, orgs []shared.ID, method sessiondom.AuthMethod, idp, connection shared.ID) {
	m.t.Helper()
	u := m.user("hash")
	for _, org := range orgs {
		m.join(u, org, "member")
	}
	m.open(name, u, method, idp, connection)
}

// addTrusted adds a person of B who is an external member of A and signed in
// through B.
func (m *matrix) addTrusted(name string, connection shared.ID) {
	m.t.Helper()
	u := m.user("hash")
	m.join(u, m.b, "member")
	m.exec(`INSERT INTO tenant_members (user_id, tenant_id, role, kind, home_tenant_id, home_domain)
		VALUES ($1, $2, 'member', 'external', $3, $4)`, u.String(), m.a.String(), m.b.String(), homeDomain)
	m.open(name, u, sessiondom.AuthMethodSSO, m.b, connection)
}

func (m *matrix) open(name string, userID shared.ID, method sessiondom.AuthMethod, idp, connection shared.ID) {
	m.t.Helper()
	sid := shared.NewID()
	s, err := sessiondom.NewWithID(sid, userID, "tok-"+sid.String(), "127.0.0.1", "node", time.Hour)
	if err != nil {
		m.t.Fatal(err)
	}
	s.SetAuthMethod(method)
	if !idp.IsZero() {
		s.SetIDPTenant(idp)
	}
	if !connection.IsZero() {
		s.SetIDPConnection(connection)
	}
	if err := m.sessions.Create(m.ctx, s); err != nil {
		m.t.Fatalf("create session: %v", err)
	}
	raw, _, err := m.gen.GenerateGlobalRefreshToken(userID.String(), "p@example.test", "p", sid.String())
	if err != nil {
		m.t.Fatal(err)
	}
	row, err := sessiondom.NewRefreshToken(userID, sid, raw, time.Hour)
	if err != nil {
		m.t.Fatal(err)
	}
	if err := m.tokens.Create(m.ctx, row); err != nil {
		m.t.Fatalf("create refresh token: %v", err)
	}
	k := &kind{name: name, user: userID, session: sid, token: raw}
	if m.count(`SELECT count(*) FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`, userID.String(), m.a.String()) == 1 {
		k.membership = m.membershipOf(userID, m.a)
	}
	m.kinds = append(m.kinds, k)
}

// opens exchanges the refresh token for an access token of the organization.
func (m *matrix) opens(k *kind, org shared.ID) bool {
	res, err := m.auth.ExchangeToken(m.ctx, authapp.ExchangeTokenInput{
		RefreshToken: k.token, TenantID: org.String(), UserAgent: "node", ClientBinding: binding})
	if err != nil {
		return false
	}
	k.token = res.RefreshToken
	return true
}

func (m *matrix) look(k *kind) cells {
	c := cells{alive: m.alive(k.session), opensA: m.opens(k, m.a), opensB: m.opens(k, m.b)}
	var org shared.ID
	switch {
	case c.opensB:
		org = m.b
	case c.opensA:
		org = m.a
	default:
		return c
	}
	res, err := m.auth.RefreshToken(m.ctx, authapp.RefreshTokenInput{
		RefreshToken: k.token, TenantID: org.String(), UserAgent: "node", ClientBinding: binding})
	if err == nil {
		k.token, c.refreshes = res.RefreshToken, true
	}
	return c
}

func (m *matrix) check(want map[string]cells) {
	m.t.Helper()
	for _, k := range m.kinds {
		if got := m.look(k); got != want[k.name] {
			m.t.Errorf("%s: got %+v, want %+v", k.name, got, want[k.name])
		}
	}
}

func baseline() map[string]cells {
	both := cells{alive: true, opensA: true, opensB: true, refreshes: true}
	onlyA := cells{alive: true, opensA: true, refreshes: true}
	return map[string]cells{
		"password":                             both,
		"social":                               both,
		"A's provider through X":               onlyA,
		"A's provider through Y":               onlyA,
		"A's provider, no recorded connection": onlyA,
		"A's SAML":                             onlyA,
		"B's session that opens A by trust":    both,
		"B's own provider":                     {alive: true, opensB: true, refreshes: true},
		"only in A":                            onlyA,
	}
}

// afterX is the table once connection X has stopped.
func afterX() map[string]cells {
	want := baseline()
	want["A's provider through X"] = cells{}
	want["A's provider, no recorded connection"] = cells{}
	return want
}

// TestSessionKinds_Matrix: who still gets in after a sign-in connection, a
// membership or an organization goes away.
func TestSessionKinds_Matrix(t *testing.T) {
	t.Run("as signed in", func(t *testing.T) {
		m := newMatrix(t)
		m.check(baseline())
	})

	t.Run("the organization A is deleted", func(t *testing.T) {
		m := newMatrix(t)
		if err := postgres.NewTenantRepository(m.db).Delete(m.ctx, m.a); err != nil {
			t.Fatalf("delete organization: %v", err)
		}
		alive := cells{alive: true, opensB: true, refreshes: true}
		m.check(map[string]cells{
			"password":                          alive,
			"social":                            alive,
			"B's session that opens A by trust": alive,
			"B's own provider":                  alive,
			"only in A":                         {alive: true},
		})
	})

	t.Run("the platform turns X off", func(t *testing.T) {
		m := newMatrix(t)
		if _, err := postgres.NewSSOLockRepository(m.db).TurnOff(m.ctx, ssolock.TurnOff{
			TenantID: m.a, ConnectionID: m.x.String(), Reason: "test", By: shared.NewID(), At: time.Now()}); err != nil {
			t.Fatalf("turn off: %v", err)
		}
		m.check(afterX())
	})

	t.Run("an owner disconnects X", func(t *testing.T) {
		m := newMatrix(t)
		actor := m.actor()
		if _, err := m.service(m.store()).Disconnect(m.ctx, actor, m.x, code(), audit(actor)); err != nil {
			t.Fatalf("disconnect: %v", err)
		}
		m.check(afterX())
	})

	t.Run("the person is removed from A", func(t *testing.T) {
		m := newMatrix(t)
		log := logger.NewNop()
		svc := tenantapp.NewTenantService(postgres.NewTenantRepository(m.db), log,
			tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(m.db), log)))
		svc.SetSessionService(authapp.NewSessionService(m.sessions, m.tokens, log))
		actx := audit(m.actor())
		for _, k := range m.kinds {
			if k.membership == "" {
				continue
			}
			if err := svc.DeprovisionMember(m.ctx, k.membership, actx); err != nil {
				t.Fatalf("remove %s: %v", k.name, err)
			}
		}
		onlyB := cells{alive: true, opensB: true, refreshes: true}
		m.check(map[string]cells{
			"password":                          onlyB,
			"social":                            onlyB,
			"B's session that opens A by trust": onlyB,
			"B's own provider":                  onlyB,
			// No other organization is left: every session ends with the
			// membership (tenant.endTenantSessions).
			"only in A": {},
		})
	})
}

func (m *matrix) actor() ownersso.Actor {
	return ownersso.Actor{TenantID: m.a, UserID: m.ownerA, SessionID: m.ownerAct, Owner: true}
}
