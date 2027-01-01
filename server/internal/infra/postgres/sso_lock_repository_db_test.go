package postgres

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
)

// turnOff stops the connection as the platform administrator does.
func (f *connectionFixture) turnOff(t *testing.T, connection string, lock bool) ssolock.TurnedOff {
	t.Helper()
	got, err := NewSSOLockRepository(&DB{DB: f.db}).TurnOff(context.Background(), ssolock.TurnOff{
		TenantID: f.tenant, ConnectionID: connection, Lock: lock, Reason: "directory taken over", By: shared.NewID(), At: time.Now()})
	if err != nil {
		t.Fatalf("turn off: %v", err)
	}
	return got
}

// unlock removes the lock as it is now.
func (f *connectionFixture) unlock(t *testing.T) {
	t.Helper()
	ctx, repo := context.Background(), NewSSOLockRepository(&DB{DB: f.db})
	lock, err := repo.Get(ctx, f.tenant)
	if err != nil || lock == nil {
		t.Fatalf("lock %+v %v", lock, err)
	}
	if had, err := repo.Unlock(ctx, f.tenant, lock.LockedAt); err != nil || !had {
		t.Fatalf("unlock: %v %v", had, err)
	}
}

// federated is an unsaved session that connection started for user.
func (f *connectionFixture) federated(t *testing.T, user shared.ID, connection string) *session.Session {
	t.Helper()
	s, err := session.New(user, shared.NewID().String(), "", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.SetAuthMethod(session.AuthMethodSSO)
	s.SetIDPTenant(f.tenant)
	if connection != "" {
		id, err := shared.IDFromString(connection)
		if err != nil {
			t.Fatal(err)
		}
		s.SetIDPConnection(id)
	}
	return s
}

func (f *connectionFixture) open(t *testing.T, s *session.Session) shared.ID {
	t.Helper()
	ctx := context.Background()
	if err := NewSessionRepository(f.db).Create(ctx, s); err != nil {
		t.Fatalf("open a session: %v", err)
	}
	rt, err := session.NewRefreshToken(s.UserID(), s.ID(), shared.NewID().String(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewRefreshTokenRepository(f.db).Create(ctx, rt); err != nil {
		t.Fatal(err)
	}
	return s.ID()
}

// alive counts what still works of the session: the session and its refresh token.
func (f *connectionFixture) alive(t *testing.T, id shared.ID) (n int) {
	t.Helper()
	if err := f.db.QueryRowContext(context.Background(), `
		SELECT (SELECT COUNT(*) FROM sessions WHERE id = $1 AND status = 'active')
		     + (SELECT COUNT(*) FROM refresh_tokens WHERE session_id = $1 AND revoked_at IS NULL)`, id.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEmergencyOff_EndsItsSessionsOnly(t *testing.T) {
	ctx := context.Background()
	f, other := newConnectionFixture(t, "off-ends"), newConnectionFixture(t, "off-other")
	ip := f.addOIDC(t, connectionTestDirectory)
	f.addSAML(t)
	saml, err := f.saml.GetByTenant(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	theirs := other.addOIDC(t, connectionTestDirectory)
	person := f.member(t, memberWays{directory: true})
	other.join(t, person, memberWays{})

	ended := map[string]shared.ID{
		"through it":              f.open(t, f.federated(t, person, ip.ID())),
		"through it, second time": f.open(t, f.federated(t, person, ip.ID())),
		"connection not known":    f.open(t, f.federated(t, f.owner, "")),
	}
	password, err := session.New(person, shared.NewID().String(), "", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]shared.ID{
		"through SAML":                       f.open(t, f.federated(t, person, saml.ID().String())),
		"with a password":                    f.open(t, password),
		"through another organization's own": other.open(t, other.federated(t, person, theirs.ID())),
	}

	repo := NewSSOLockRepository(&DB{DB: f.db})
	if n, err := repo.SignedInThrough(ctx, f.tenant, ip.ID(), true); err != nil || n != 2 {
		t.Errorf("%d people would be signed out, %v; want 2", n, err)
	}
	got := f.turnOff(t, ip.ID(), true)
	if got.Provider != "entra_id" || got.Name != "c" || !got.Locked || got.People() != 2 || len(got.Sessions) != len(ended) {
		t.Errorf("answer %+v", got)
	}
	for name, id := range ended {
		if n := f.alive(t, id); n != 0 {
			t.Errorf("%s: %d still work", name, n)
		}
	}
	for name, id := range kept {
		if n := f.alive(t, id); n != 2 {
			t.Errorf("%s: %d of 2 still work", name, n)
		}
	}
	if after, err := f.ips.GetByID(ctx, f.tenant.String(), ip.ID()); err != nil || after.IsActive() || after.ClientID() != "client" {
		t.Errorf("the connection must be off and otherwise unchanged: %+v %v", after, err)
	}
	if n := other.on(t); n != 1 {
		t.Errorf("the other organization has %d connections on, want 1", n)
	}

	// Again, for a connection that is off.
	if again := f.turnOff(t, ip.ID(), true); len(again.Sessions) != 0 || !again.Locked {
		t.Errorf("second time: %+v", again)
	}
	for name, id := range map[string]string{"another organization's": theirs.ID(), "none": shared.NewID().String(), "not an id": "x"} {
		if _, err := repo.TurnOff(ctx, ssolock.TurnOff{TenantID: f.tenant, ConnectionID: id, Reason: "r", By: f.owner, At: time.Now()}); !errors.Is(err, identityprovider.ErrNotFound) {
			t.Errorf("%s: %v, want not found", name, err)
		}
	}
}

// Keeping a session alive with a copy read before it ended does not bring it back.
func TestEmergencyOff_ActivityDoesNotReviveASession(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-revive")
	ip := f.addOIDC(t, connectionTestDirectory)
	id := f.open(t, f.federated(t, f.owner, ip.ID()))
	sessions := NewSessionRepository(f.db)
	stale, err := sessions.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	f.turnOff(t, ip.ID(), false)
	stale.UpdateActivity()
	if err := sessions.Update(ctx, stale); !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("%v, want ErrSessionNotFound", err)
	}
	if n := f.alive(t, id); n != 0 {
		t.Errorf("%d still work", n)
	}
}

// The last connection, SAML, while single sign-on is required: the rule that
// keeps the last one does not hold up the platform administrator.
func TestEmergencyOff_LastConnectionWhileRequired(t *testing.T) {
	f := newConnectionFixture(t, "off-last")
	f.addSAML(t)
	f.require(t, true)
	saml, err := f.saml.GetByTenant(context.Background(), f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.turnOff(t, saml.ID().String(), true); got.Provider != "saml" {
		t.Errorf("answer %+v", got)
	}
	if n := f.on(t); n != 0 {
		t.Errorf("%d connections on", n)
	}
}

// A sign-in that started before the connection was turned off must not leave a
// session behind, whichever of the two is first.
func TestEmergencyOff_SignInInProgress(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-race")
	ip := f.addOIDC(t, connectionTestDirectory)
	person := f.member(t, memberWays{directory: true})
	sessions, lock := NewSessionRepository(f.db), NewSSOLockRepository(&DB{DB: f.db})

	for range 10 {
		f.exec(t, `UPDATE tenant_identity_providers SET is_active = true WHERE id = $1`, ip.ID())
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 8 {
			s := f.federated(t, person, ip.ID())
			wg.Go(func() {
				<-start
				if err := sessions.Create(ctx, s); err != nil && !errors.Is(err, session.ErrConnectionOff) {
					t.Errorf("sign in: %v", err)
				}
			})
		}
		wg.Go(func() {
			<-start
			if _, err := lock.TurnOff(ctx, ssolock.TurnOff{TenantID: f.tenant, ConnectionID: ip.ID(), Reason: "r", By: f.owner, At: time.Now()}); err != nil {
				t.Errorf("turn off: %v", err)
			}
		})
		close(start)
		wg.Wait()
		var n int
		if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE idp_tenant_id = $1 AND status = 'active'`,
			f.tenant.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%d sessions outlived the connection", n)
		}
	}
	if err := sessions.Create(ctx, f.federated(t, person, ip.ID())); !errors.Is(err, session.ErrConnectionOff) {
		t.Errorf("a sign-in after it: %v, want ErrConnectionOff", err)
	}
	if err := sessions.Create(ctx, f.federated(t, person, shared.NewID().String())); !errors.Is(err, session.ErrConnectionOff) {
		t.Errorf("a removed connection: %v, want ErrConnectionOff", err)
	}
}

// Every write that could bring sign-in back is refused while locked, and works
// after unlocking.
func TestEmergencyOff_LockedRefusesOwner(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-locked")
	ip := f.addOIDC(t, connectionTestDirectory)
	f.turnOff(t, ip.ID(), true)
	repo := NewSSOLockRepository(&DB{DB: f.db})
	on, err := f.ips.GetByID(ctx, f.tenant.String(), ip.ID())
	if err != nil {
		t.Fatal(err)
	}
	on.SetActive(true)

	security := func(required bool) error {
		org, err := f.tenants.GetByID(ctx, f.tenant)
		if err != nil {
			t.Fatal(err)
		}
		before, present := org.Settings()["security"]
		return f.tenants.UpdateSettingsSection(ctx, f.tenant, "security", before, present, map[string]any{"sso_enforced": required})
	}
	writes := map[string]func() error{
		"turn on":    func() error { return f.ips.Update(ctx, on) },
		"save SAML":  func() error { return f.saml.Upsert(ctx, f.samlConfig(true)) },
		"approve on": func() error { return f.approve(t, ssochange.KindIdPUpdate, ssochange.LiveWrite{IdPUpdate: on}) },
		"approve SAML": func() error {
			return f.approve(t, ssochange.KindSAMLConfig, ssochange.LiveWrite{SAML: f.samlConfig(true)})
		},
		"require sign-on": func() error { return security(true) },
	}
	for name, write := range writes {
		if err := write(); !errors.Is(err, ssolock.ErrLocked) {
			t.Errorf("%s: %v, want ErrLocked", name, err)
		}
	}
	if n := f.on(t); n != 0 {
		t.Fatalf("%d connections on while locked", n)
	}

	// Turning another one off without a lock does not unlock.
	if got := f.turnOff(t, ip.ID(), false); !got.Locked {
		t.Error("turned off without a lock, and the organization is no longer locked")
	}
	lock, err := repo.Get(ctx, f.tenant)
	if err != nil || lock == nil || lock.Reason != "directory taken over" {
		t.Fatalf("lock %+v %v", lock, err)
	}
	if had, err := repo.Unlock(ctx, f.tenant, lock.LockedAt); err != nil || !had {
		t.Fatalf("unlock: %v %v", had, err)
	}
	if had, err := repo.Unlock(ctx, f.tenant, lock.LockedAt); err != nil || had {
		t.Errorf("unlocked twice: %v %v", had, err)
	}
	if lock, err := repo.Get(ctx, f.tenant); err != nil || lock != nil {
		t.Errorf("after unlocking: %+v %v", lock, err)
	}
	if n := f.on(t); n != 0 {
		t.Errorf("unlocking turned %d on", n)
	}
	if err := f.ips.Update(ctx, on); err != nil {
		t.Errorf("turn on after unlocking: %v", err)
	}
}

func TestEmergencyOff_LockedRefusesNewConnection(t *testing.T) {
	ctx := context.Background()
	f, other := newConnectionFixture(t, "off-new"), newConnectionFixture(t, "off-new-other")
	ip := f.addOIDC(t, connectionTestDirectory)
	f.turnOff(t, ip.ID(), true)
	if err := f.ips.Delete(ctx, f.tenant.String(), ip.ID()); err != nil {
		t.Fatalf("removing is allowed while locked: %v", err)
	}
	same := func(tenant shared.ID) *identityprovider.IdentityProvider {
		n := identityprovider.New(shared.NewID().String(), tenant.String(), identityprovider.ProviderEntraID, "c", "client", "secret")
		n.SetTenantIdentifier(connectionTestDirectory)
		return n
	}
	if err := f.ips.Create(ctx, same(f.tenant)); !errors.Is(err, ssolock.ErrLocked) {
		t.Errorf("an identical connection: %v, want ErrLocked", err)
	}
	if err := f.approve(t, ssochange.KindIdPCreate, ssochange.LiveWrite{IdPCreate: same(f.tenant)}); !errors.Is(err, ssolock.ErrLocked) {
		t.Errorf("an approved one: %v, want ErrLocked", err)
	}
	if err := other.ips.Create(ctx, same(other.tenant)); err != nil {
		t.Errorf("another organization is not locked: %v", err)
	}
}

func TestLocked_OwnerMayStopRequiring(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-stop")
	ip := f.addOIDC(t, connectionTestDirectory)
	f.require(t, true)
	f.turnOff(t, ip.ID(), true)
	save := func(required bool) error {
		org, err := f.tenants.GetByID(ctx, f.tenant)
		if err != nil {
			t.Fatal(err)
		}
		before, present := org.Settings()["security"]
		return f.tenants.UpdateSettingsSection(ctx, f.tenant, "security", before, present, map[string]any{"sso_enforced": required})
	}
	if err := save(false); err != nil {
		t.Fatalf("stop requiring: %v", err)
	}
	if err := save(true); !errors.Is(err, ssolock.ErrLocked) {
		t.Errorf("require again: %v, want ErrLocked", err)
	}
}

// An older API instance does not know the lock: a sign-in it was finishing when the
// connection was turned off still opens a session, without saying through which
// connection. Such a session does not work on an updated instance, and unlocking
// does not bring it back.
func TestEmergencyOff_SessionOfAnOlderInstance(t *testing.T) {
	ctx := context.Background()
	f, other := newConnectionFixture(t, "off-older"), newConnectionFixture(t, "off-older-other")
	ip := f.addOIDC(t, connectionTestDirectory)
	f.addSAML(t)
	saml, err := f.saml.GetByTenant(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	person := f.member(t, memberWays{directory: true})
	other.join(t, person, memberWays{})
	works := func(id shared.ID) bool {
		t.Helper()
		s, err := NewSessionRepository(f.db).GetByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return s.IsActive()
	}

	before := f.open(t, f.federated(t, person, ""))
	if !works(before) {
		t.Fatal("a session from before the upgrade must work while nothing is locked")
	}
	f.turnOff(t, ip.ID(), true)
	late := f.open(t, f.federated(t, person, ""))
	revived := f.open(t, f.federated(t, person, saml.ID().String()))
	f.exec(t, `UPDATE sessions SET idp_connection_id = $1 WHERE id = $2`, ip.ID(), revived.String())
	password, err := session.New(person, shared.NewID().String(), "", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]shared.ID{
		"through the connection that is on": f.open(t, f.federated(t, person, saml.ID().String())),
		"with a password":                   f.open(t, password),
		"of another organization":           other.open(t, other.federated(t, person, "")),
	}
	for name, id := range map[string]shared.ID{"opened late": late, "revived": revived} {
		if works(id) {
			t.Errorf("%s: still works while locked", name)
		}
	}
	for name, id := range kept {
		if !works(id) {
			t.Errorf("%s: ended", name)
		}
	}

	f.unlock(t)
	for name, id := range map[string]shared.ID{"opened late": late, "revived": revived} {
		if works(id) || f.alive(t, id) != 0 {
			t.Errorf("%s: works again after unlocking", name)
		}
	}
	for name, id := range kept {
		if n := f.alive(t, id); !works(id) || n != 2 {
			t.Errorf("%s: %d of 2 still work after unlocking", name, n)
		}
	}
}

// A session of a connection that was removed ends when another one is turned off,
// also without the lock. Another organization's stays.
func TestEmergencyOff_EndsSessionsOfARemovedConnection(t *testing.T) {
	ctx := context.Background()
	f, other := newConnectionFixture(t, "off-removed"), newConnectionFixture(t, "off-removed-other")
	ip, theirs := f.addOIDC(t, connectionTestDirectory), other.addOIDC(t, connectionTestDirectory)
	f.addSAML(t)
	saml, err := f.saml.GetByTenant(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	person := f.member(t, memberWays{directory: true})
	other.join(t, person, memberWays{})
	removed := f.open(t, f.federated(t, person, ip.ID()))
	kept := other.open(t, other.federated(t, person, theirs.ID()))
	if err := f.ips.Delete(ctx, f.tenant.String(), ip.ID()); err != nil {
		t.Fatal(err)
	}
	if err := other.ips.Delete(ctx, other.tenant.String(), theirs.ID()); err != nil {
		t.Fatal(err)
	}
	if n := f.alive(t, removed); n != 2 {
		t.Fatalf("removing a connection ends no session: %d of 2 work", n)
	}

	repo := NewSSOLockRepository(&DB{DB: f.db})
	if n, err := repo.SignedInThrough(ctx, f.tenant, saml.ID().String(), false); err != nil || n != 1 {
		t.Errorf("%d people would be signed out, %v; want 1", n, err)
	}
	if got := f.turnOff(t, saml.ID().String(), false); len(got.Sessions) != 1 || got.Locked {
		t.Errorf("answer %+v", got)
	}
	if n := f.alive(t, removed); n != 0 {
		t.Errorf("%d still work of the removed connection", n)
	}
	if n := f.alive(t, kept); n != 2 {
		t.Errorf("another organization's: %d of 2 work", n)
	}
}

// With the lock only sessions of connections that are on go on, so the number
// before the click and the sessions that end count the others too.
func TestEmergencyOff_LockEndsSessionsOfConnectionsThatAreOff(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-earlier")
	ip := f.addOIDC(t, connectionTestDirectory)
	f.addSAML(t)
	saml, err := f.saml.GetByTenant(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	earlier := f.open(t, f.federated(t, f.member(t, memberWays{directory: true}), ip.ID()))
	ip.SetActive(false)
	if err := f.ips.Update(ctx, ip); err != nil {
		t.Fatal(err)
	}
	repo := NewSSOLockRepository(&DB{DB: f.db})
	for lock, want := range map[bool]int{false: 0, true: 1} {
		if n, err := repo.SignedInThrough(ctx, f.tenant, saml.ID().String(), lock); err != nil || n != want {
			t.Errorf("lock %v: %d people would be signed out, %v; want %d", lock, n, err, want)
		}
	}
	if got := f.turnOff(t, saml.ID().String(), false); len(got.Sessions) != 0 || f.alive(t, earlier) != 2 {
		t.Errorf("without the lock: %+v, %d of 2 work", got, f.alive(t, earlier))
	}
	if got := f.turnOff(t, saml.ID().String(), true); len(got.Sessions) != 1 || f.alive(t, earlier) != 0 {
		t.Errorf("with the lock: %+v, %d still work", got, f.alive(t, earlier))
	}
}

// A session that does not say its connection is replaced by the one after the
// account's own second factor. Turned off at that moment, without the lock, neither
// is left, whichever is first.
func TestContinuedSession_NotAfterTurnOff(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-continued")
	ip := f.addOIDC(t, connectionTestDirectory)
	person := f.member(t, memberWays{directory: true})
	sessions, lock := NewSessionRepository(f.db), NewSSOLockRepository(&DB{DB: f.db})
	next := func(from *session.Session) *session.Session {
		s, err := session.New(person, shared.NewID().String(), "", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		s.ContinueFederation(from)
		return s
	}

	from := f.federated(t, person, "")
	f.open(t, from)
	if err := sessions.Create(ctx, next(from)); err != nil {
		t.Fatalf("continue: %v", err)
	}
	if f.alive(t, from.ID()) != 0 {
		t.Error("the session before the code still works")
	}
	if err := sessions.Create(ctx, next(from)); !errors.Is(err, session.ErrSessionRevoked) {
		t.Errorf("continued twice: %v, want ErrSessionRevoked", err)
	}

	for range 10 {
		f.exec(t, `UPDATE tenant_identity_providers SET is_active = true WHERE id = $1`, ip.ID())
		from := f.federated(t, person, "")
		f.open(t, from)
		s := next(from)
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			if err := sessions.Create(ctx, s); err != nil && !errors.Is(err, session.ErrSessionRevoked) {
				t.Errorf("continue: %v", err)
			}
		})
		wg.Go(func() {
			<-start
			if _, err := lock.TurnOff(ctx, ssolock.TurnOff{TenantID: f.tenant, ConnectionID: ip.ID(), Reason: "r", By: f.owner, At: time.Now()}); err != nil {
				t.Errorf("turn off: %v", err)
			}
		})
		close(start)
		wg.Wait()
		var n int
		if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE idp_tenant_id = $1 AND status = 'active'`,
			f.tenant.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%d sessions outlived the connection", n)
		}
	}
}

// A session that the lock ended confirms no sensitive action while its access token
// runs out, and is not among the person's sessions.
func TestEndedByLock_ConfirmsNothing(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-confirm")
	ip := f.addOIDC(t, connectionTestDirectory)
	person := f.member(t, memberWays{directory: true})
	sessions := NewSessionRepository(f.db)
	id := f.open(t, f.federated(t, person, ""))
	if ok, err := sessions.MarkStepUp(ctx, id, person, f.tenant, time.Now()); err != nil || !ok {
		t.Fatalf("before: %v %v", ok, err)
	}
	f.turnOff(t, ip.ID(), true)
	f.exec(t, `UPDATE sessions SET status = 'active' WHERE id = $1`, id.String()) // as an older instance leaves it

	if ok, err := sessions.MarkStepUp(ctx, id, person, f.tenant, time.Now()); err != nil || ok {
		t.Errorf("confirmed: %v %v", ok, err)
	}
	if ok, err := sessions.SpendRecentAuth(ctx, id, person, f.tenant, time.Now().Add(-time.Hour)); err != nil || ok {
		t.Errorf("used an earlier confirmation: %v %v", ok, err)
	}
	if _, err := sessions.RecentAuthAt(ctx, id, person, f.tenant); !errors.Is(err, session.ErrSessionNotFound) {
		t.Errorf("recent sign-in: %v, want ErrSessionNotFound", err)
	}
	list, err := sessions.GetActiveByUserID(ctx, person)
	if err != nil || len(list) != 1 || list[0].IsActive() {
		t.Errorf("the person's sessions: %+v %v; want it read, and over", list, err)
	}
}

// Unlocking names the lock it saw. One that was set again meanwhile stays.
func TestUnlock_OnlyTheLockItSaw(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-unlock")
	ip := f.addOIDC(t, connectionTestDirectory)
	repo := NewSSOLockRepository(&DB{DB: f.db})
	f.turnOff(t, ip.ID(), true)
	seen, err := repo.Get(ctx, f.tenant)
	if err != nil || seen == nil {
		t.Fatalf("%+v %v", seen, err)
	}
	time.Sleep(time.Millisecond) // the database keeps microseconds
	f.turnOff(t, ip.ID(), true)
	if had, err := repo.Unlock(ctx, f.tenant, seen.LockedAt); !errors.Is(err, ssolock.ErrLockChanged) || had {
		t.Errorf("an older lock: %v %v, want ErrLockChanged", had, err)
	}
	if lock, err := repo.Get(ctx, f.tenant); err != nil || lock == nil {
		t.Errorf("the lock is gone: %+v %v", lock, err)
	}
	f.unlock(t)
}

// An organization whose connections are all off or removed can be locked by itself.
func TestLockByItself(t *testing.T) {
	ctx := context.Background()
	f, other := newConnectionFixture(t, "lock-alone"), newConnectionFixture(t, "lock-alone-other")
	repo := NewSSOLockRepository(&DB{DB: f.db})
	ip, theirs := f.addOIDC(t, connectionTestDirectory), other.addOIDC(t, connectionTestDirectory)
	person := f.member(t, memberWays{directory: true})
	other.join(t, person, memberWays{})
	lock := func(tenant shared.ID) ([]ssolock.Session, error) {
		return repo.Lock(ctx, ssolock.LockRequest{TenantID: tenant, Reason: "directory taken over", By: shared.NewID(), At: time.Now()})
	}
	if _, err := lock(f.tenant); !errors.Is(err, ssolock.ErrConnectionOn) {
		t.Errorf("with a connection on: %v, want ErrConnectionOn", err)
	}
	if locked, err := repo.Locked(ctx, f.tenant); err != nil || locked {
		t.Fatalf("a refused request locked: %v %v", locked, err)
	}

	removed := f.open(t, f.federated(t, person, ip.ID()))
	kept := other.open(t, other.federated(t, person, theirs.ID()))
	if err := f.ips.Delete(ctx, f.tenant.String(), ip.ID()); err != nil {
		t.Fatal(err)
	}
	ended, err := lock(f.tenant)
	if err != nil || len(ended) != 1 || ended[0].ID != removed.String() {
		t.Fatalf("ended %+v, %v", ended, err)
	}
	if f.alive(t, removed) != 0 || f.alive(t, kept) != 2 {
		t.Errorf("%d of the removed connection work, %d of 2 of the other organization", f.alive(t, removed), f.alive(t, kept))
	}
	for tenant, want := range map[shared.ID]bool{f.tenant: true, other.tenant: false} {
		if locked, err := repo.Locked(ctx, tenant); err != nil || locked != want {
			t.Errorf("locked %v %v, want %v", locked, err, want)
		}
	}
	if err := f.saml.Upsert(ctx, f.samlConfig(true)); !errors.Is(err, ssolock.ErrLocked) {
		t.Errorf("a new connection: %v, want ErrLocked", err)
	}
	if _, err := lock(f.tenant); !errors.Is(err, ssolock.ErrLocked) {
		t.Errorf("locked twice: %v, want ErrLocked", err)
	}
	if _, err := lock(shared.NewID()); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("no such organization: %v, want not found", err)
	}
}

// A save, or an approval, that read the connection before it was turned off and is
// written after it leaves it off. Turning on is its own change.
func TestSaveReadBeforeTurnOff_LeavesItOff(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-stale-save")
	ip := f.addOIDC(t, connectionTestDirectory)
	f.addSAML(t)
	saml, err := f.saml.GetByTenant(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	ip.SetDisplayName("Renamed")
	ip.SetActive(true) // a form sends every field
	same := f.samlConfig(true).WithEnabledUnchanged(true)
	f.turnOff(t, ip.ID(), false)
	f.turnOff(t, saml.ID().String(), false)

	for name, write := range map[string]func() error{
		"save": func() error { return f.ips.Update(ctx, ip) },
		"approve": func() error {
			return f.approve(t, ssochange.KindIdPUpdate, ssochange.LiveWrite{IdPUpdate: ip})
		},
		"save SAML": func() error { return f.saml.Upsert(ctx, same) },
		"approve SAML": func() error {
			return f.approve(t, ssochange.KindSAMLConfig, ssochange.LiveWrite{SAML: same})
		},
	} {
		if err := write(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if n := f.on(t); n != 0 {
			t.Errorf("%s: %d connections on", name, n)
		}
	}
	if ip.IsActive() || same.Enabled() {
		t.Error("the saved connections do not say that they are off")
	}
	now, err := f.ips.GetByID(ctx, f.tenant.String(), ip.ID())
	if err != nil || now.DisplayName() != "Renamed" {
		t.Fatalf("the rest of the change is not saved: %+v %v", now, err)
	}
	now.SetActive(true)
	if err := f.ips.Update(ctx, now); err != nil || f.on(t) != 1 {
		t.Errorf("turning it on: %v, %d on", err, f.on(t))
	}
}

// Only a connection that was off when the organization was locked, or turned off
// since, is named when it is on. One that stayed on is not.
func TestLocked_NamesWhatWasTurnedOnSince(t *testing.T) {
	ctx := context.Background()
	f, other := newConnectionFixture(t, "lock-since"), newConnectionFixture(t, "lock-since-other")
	ip := f.addOIDC(t, connectionTestDirectory)
	f.addSAML(t)
	other.addOIDC(t, connectionTestDirectory)
	saml, err := f.saml.GetByTenant(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	repo := NewSSOLockRepository(&DB{DB: f.db})
	since := func() (names []string) {
		t.Helper()
		list, err := repo.TurnedOnSince(ctx, f.tenant)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range list {
			names = append(names, c.Provider)
		}
		slices.Sort(names)
		return names
	}
	if got := since(); len(got) != 0 {
		t.Errorf("not locked: %v", got)
	}
	f.turnOff(t, ip.ID(), true)
	if got := since(); len(got) != 0 {
		t.Errorf("the one that stayed on is named: %v", got)
	}
	// As an API instance of an older version does.
	f.exec(t, `UPDATE tenant_identity_providers SET is_active = true WHERE id = $1`, ip.ID())
	if got := since(); !slices.Equal(got, []string{"entra_id"}) {
		t.Errorf("turned on since: %v", got)
	}
	f.turnOff(t, saml.ID().String(), false)
	f.exec(t, `UPDATE saml_providers SET enabled = true WHERE tenant_id = $1`, f.tenant.String())
	if got := since(); !slices.Equal(got, []string{"entra_id", "saml"}) {
		t.Errorf("both: %v", got)
	}
	f.turnOff(t, ip.ID(), true)
	if got := since(); !slices.Equal(got, []string{"saml"}) {
		t.Errorf("locking again hides the other one: %v", got)
	}
}

// propose stores a change that waits for an owner.
func (f *connectionFixture) propose(t *testing.T, kind ssochange.Kind, target string) shared.ID {
	t.Helper()
	id := shared.NewID()
	if err := f.changes.Create(context.Background(), &ssochange.Change{ID: id, TenantID: f.tenant, Kind: kind, TargetID: target,
		Status: ssochange.StatusPending, Payload: []byte(`{"is_active":true,"enabled":true}`), SecretEncrypted: "secret",
		RequestedByEmail: "admin@example.test", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return id
}

// closedBecause checks that each change no longer waits, keeps no secret, says why,
// and cannot be approved; an empty reason means that it still waits.
func (f *connectionFixture) closedBecause(t *testing.T, want map[shared.ID]ssochange.ClosedReason) {
	t.Helper()
	ctx := context.Background()
	for id, reason := range want {
		c, err := f.changes.Get(ctx, f.tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		if reason == "" {
			if c.Status != ssochange.StatusPending || c.ClosedReason != "" || c.SecretEncrypted == "" {
				t.Errorf("%s no longer waits: %+v", c.Kind, c)
			}
			continue
		}
		if c.Status != ssochange.StatusSuperseded || c.ClosedReason != reason || c.DecidedAt == nil || c.DecidedBy != nil || c.SecretEncrypted != "" {
			t.Errorf("%s: %+v, want closed because %q", c.Kind, c, reason)
		}
		if err := f.changes.Approve(ctx, f.tenant, id, f.owner, ssochange.LiveWrite{SAML: f.samlConfig(true)}); !errors.Is(err, ssochange.ErrNotPending) {
			t.Errorf("approving a closed %s: %v, want no longer pending", c.Kind, err)
		}
	}
}

// Turning a connection off closes the changes of that connection that wait for an
// owner: one of them could turn it on again. Every other change waits on.
func TestTurnOff_ClosesItsWaitingChanges(t *testing.T) {
	ctx := context.Background()
	f, other := newConnectionFixture(t, "off-closes"), newConnectionFixture(t, "off-closes-other")
	ip := f.addOIDC(t, connectionTestDirectory)
	f.addSAML(t)
	saml, err := f.saml.GetByTenant(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	other.addSAML(t)
	theirs := other.propose(t, ssochange.KindSAMLConfig, "")
	mine, another := f.propose(t, ssochange.KindIdPUpdate, ip.ID()), f.propose(t, ssochange.KindIdPUpdate, shared.NewID().String())
	samlEdit, domain := f.propose(t, ssochange.KindSAMLConfig, ""), f.propose(t, ssochange.KindDomainJIT, shared.NewID().String())

	if got := f.turnOff(t, ip.ID(), false); got.ChangesClosed != 1 {
		t.Errorf("closed %d changes, want 1", got.ChangesClosed)
	}
	f.closedBecause(t, map[shared.ID]ssochange.ClosedReason{mine: ssochange.ClosedTurnedOff, another: "", samlEdit: "", domain: ""})
	if got := f.turnOff(t, saml.ID().String(), false); got.ChangesClosed != 1 {
		t.Errorf("SAML: closed %d changes, want 1", got.ChangesClosed)
	}
	f.closedBecause(t, map[shared.ID]ssochange.ClosedReason{samlEdit: ssochange.ClosedTurnedOff, another: "", domain: ""})
	other.closedBecause(t, map[shared.ID]ssochange.ClosedReason{theirs: ""})
}

// Removing a connection closes them too. A removal that is refused closes nothing.
func TestRemovedConnection_ClosesItsWaitingChanges(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "removed-closes")
	ip := f.addOIDC(t, connectionTestDirectory)
	change := f.propose(t, ssochange.KindIdPUpdate, ip.ID())
	f.require(t, true)
	if err := f.ips.Delete(ctx, f.tenant.String(), ip.ID()); !errors.Is(err, identityprovider.ErrLastConnection) {
		t.Fatalf("remove the last connection: %v", err)
	}
	f.closedBecause(t, map[shared.ID]ssochange.ClosedReason{change: ""})

	f.addSAML(t)
	samlEdit := f.propose(t, ssochange.KindSAMLConfig, "")
	if err := f.ips.Delete(ctx, f.tenant.String(), ip.ID()); err != nil {
		t.Fatal(err)
	}
	f.closedBecause(t, map[shared.ID]ssochange.ClosedReason{change: ssochange.ClosedRemoved, samlEdit: ""})
	f.require(t, false)
	if err := f.saml.Delete(ctx, f.tenant); err != nil {
		t.Fatal(err)
	}
	f.closedBecause(t, map[shared.ID]ssochange.ClosedReason{samlEdit: ssochange.ClosedRemoved})

	// A first configuration is not an edit of the one that is gone.
	first := f.propose(t, ssochange.KindSAMLConfig, "")
	if err := f.saml.Delete(ctx, f.tenant); err != nil {
		t.Fatal(err)
	}
	f.closedBecause(t, map[shared.ID]ssochange.ClosedReason{first: ""})
}

// An owner who approves while the connection is being turned off: either the
// approval came first and the connection is off after it, or it is refused.
func TestTurnOff_ApprovedAtTheSameTime(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "off-approve-race")
	ip := f.addOIDC(t, connectionTestDirectory)
	for range 20 {
		f.exec(t, `UPDATE tenant_identity_providers SET is_active = false WHERE id = $1`, ip.ID())
		on, err := f.ips.GetByID(ctx, f.tenant.String(), ip.ID())
		if err != nil {
			t.Fatal(err)
		}
		on.SetActive(true)
		id := f.propose(t, ssochange.KindIdPUpdate, ip.ID())
		var approved error
		var wg sync.WaitGroup
		wg.Go(func() { approved = f.changes.Approve(ctx, f.tenant, id, f.owner, ssochange.LiveWrite{IdPUpdate: on}) })
		f.turnOff(t, ip.ID(), false)
		wg.Wait()
		if approved != nil && !errors.Is(approved, ssochange.ErrNotPending) {
			t.Fatalf("approve: %v", approved)
		}
		if n := f.on(t); n != 0 {
			t.Fatalf("%d connections on after turning it off (approve: %v)", n, approved)
		}
	}
}
