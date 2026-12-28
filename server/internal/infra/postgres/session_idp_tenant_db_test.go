package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// TestSessionRepository_IDPTenantRoundTrip verifies sessions.idp_tenant_id
// (migration 000269): the organization whose IdP issued a federated session
// survives a write/read, a session without one reads back with none (the
// pre-migration / social OAuth / password case — exempt nowhere), and deleting
// the organization clears it rather than the session.
//
// DB-gated: needs DATABASE_URL pointing at a *_test database.
func TestSessionRepository_IDPTenantRoundTrip(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	// t.Cleanup, not defer: the row cleanups below run after the test body,
	// so the connection must outlive them (cleanups run last-registered first).
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Ping(); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	ctx := context.Background()

	tenantID := shared.NewID()
	mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1,$2,$3)`,
		tenantID.String(), "idp-tenant-test", "idp-"+tenantID.String()[24:])
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id=$1`, tenantID.String()) })
	userID := shared.NewID()
	mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1,$2,$3)`,
		userID.String(), "idp-"+userID.String()[24:]+"@example.com", "IdP Tenant")
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id=$1`, userID.String()) })

	repo := NewSessionRepository(db)

	fed, err := session.NewWithID(shared.NewID(), userID, "tok-fed", "", "", time.Hour)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	fed.SetAuthMethod(session.AuthMethodSAML)
	fed.SetIDPTenant(tenantID)
	if err := repo.Create(ctx, fed); err != nil {
		t.Fatalf("create federated session: %v", err)
	}

	social, err := session.NewWithID(shared.NewID(), userID, "tok-social", "", "", time.Hour)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	social.SetAuthMethod(session.AuthMethodSSO)
	if err := repo.Create(ctx, social); err != nil {
		t.Fatalf("create social session: %v", err)
	}

	got, err := repo.GetByID(ctx, fed.ID())
	if err != nil {
		t.Fatalf("get federated: %v", err)
	}
	if !got.IDPTenantID().Equals(tenantID) || !got.FederatedFor(tenantID.String()) {
		t.Fatalf("issuing tenant = %s, want %s", got.IDPTenantID(), tenantID)
	}
	if got.FederatedFor(shared.NewID().String()) {
		t.Fatal("must not count as SSO for another organization")
	}

	// Update must not clear the issuing organization.
	got.UpdateActivity()
	if err := repo.Update(ctx, got); err != nil {
		t.Fatalf("update: %v", err)
	}
	active, err := repo.GetActiveByUserID(ctx, userID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(active) != 2 {
		t.Fatalf("active sessions = %d, want 2", len(active))
	}
	for _, s := range active {
		switch s.ID() {
		case fed.ID():
			if !s.IDPTenantID().Equals(tenantID) {
				t.Fatalf("after update issuing tenant = %s, want %s", s.IDPTenantID(), tenantID)
			}
		case social.ID():
			if !s.IDPTenantID().IsZero() || s.FederatedFor(tenantID.String()) {
				t.Fatalf("social session must have no issuing tenant, got %s", s.IDPTenantID())
			}
		}
	}

	// Deleting the organization keeps the session but clears the issuer, so it
	// is exempt nowhere.
	mustExec(t, db, `DELETE FROM tenants WHERE id=$1`, tenantID.String())
	got, err = repo.GetByID(ctx, fed.ID())
	if err != nil {
		t.Fatalf("get after tenant delete: %v", err)
	}
	if !got.IDPTenantID().IsZero() {
		t.Fatalf("issuer should be cleared with the organization, got %s", got.IDPTenantID())
	}
}

// The proof of the account's own second factor, and the step that asks for it
// tied to its session, survive a write and read; the step ends with the session.
func TestSessionOwnFactor_RoundTrip_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	userID := shared.NewID()
	mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1,$2,$3)`,
		userID.String(), "own-"+userID.String()[24:]+"@example.com", "Own Factor")
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id=$1`, userID.String()) })

	sessions := NewSessionRepository(db)
	at := time.Now().UTC().Truncate(time.Millisecond)
	for name, want := range map[string]time.Time{"proven": at, "not proven": {}} {
		s, err := session.NewWithID(shared.NewID(), userID, "tok-"+name, "", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		s.SetOwnFactorAt(want)
		if err := sessions.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
		got, err := sessions.GetByID(ctx, s.ID())
		if err != nil || !got.OwnFactorAt().Equal(want) {
			t.Fatalf("%s: own factor at %v, want %v (%v)", name, got.OwnFactorAt(), want, err)
		}

		steps := NewUserMFARepository(&DB{DB: db})
		c := &mfa.Challenge{ID: shared.NewID(), UserID: userID, TokenHash: "hash-" + s.ID().String(),
			Purpose: mfa.PurposeVerifySession, SessionID: s.ID(), ExpiresAt: at.Add(time.Minute), CreatedAt: at}
		if err := steps.CreateChallenge(ctx, c); err != nil {
			t.Fatal(err)
		}
		back, err := steps.GetChallengeByTokenHash(ctx, c.TokenHash)
		if err != nil || back.SessionID != s.ID() || back.Purpose != mfa.PurposeVerifySession {
			t.Fatalf("challenge = %+v, %v", back, err)
		}
		// A step without its session, or a plain step with one, is refused.
		bad := *c
		bad.ID, bad.TokenHash, bad.SessionID = shared.NewID(), "a-"+c.TokenHash, shared.ID{}
		if steps.CreateChallenge(ctx, &bad) == nil {
			t.Fatal("a session step without a session must be refused")
		}
		bad.ID, bad.TokenHash, bad.Purpose, bad.SessionID = shared.NewID(), "b-"+c.TokenHash, mfa.PurposeVerify, s.ID()
		if steps.CreateChallenge(ctx, &bad) == nil {
			t.Fatal("a plain step must not name a session")
		}
		mustExec(t, db, `DELETE FROM sessions WHERE id=$1`, s.ID().String())
		if _, err := steps.GetChallengeByTokenHash(ctx, c.TokenHash); err == nil {
			t.Fatal("the step must end with its session")
		}
	}
}

// Erasing an organization ends the sessions its identity provider issued:
// without an issuer they would read as the account's own social sign-in. The
// person's other sessions stay.
//
// DB-gated: needs DATABASE_URL pointing at a *_test database.
func TestDeleteOrganization_EndsSessionsItsProviderIssued(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	erased, kept, userID := shared.NewID(), shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{erased, kept} {
		mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1,$2,$3)`, id.String(), "issuer", "issuer-"+id.String()[24:])
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id=$1`, id.String()) })
	}
	mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1,$2,$3)`,
		userID.String(), "issuer-"+userID.String()[24:]+"@example.com", "Person")
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id=$1`, userID.String()) })

	repo := NewSessionRepository(db)
	create := func(method session.AuthMethod, issuer shared.ID) shared.ID {
		s, err := session.NewWithID(shared.NewID(), userID, "tok-"+shared.NewID().String(), "", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		s.SetAuthMethod(method)
		if !issuer.IsZero() {
			s.SetIDPTenant(issuer)
		}
		if err := repo.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
		return s.ID()
	}
	want := map[shared.ID]bool{
		create(session.AuthMethodSSO, erased):           false,
		create(session.AuthMethodSAML, erased):          false,
		create(session.AuthMethodSSO, kept):             true,
		create(session.AuthMethodSSO, shared.ID{}):      true,
		create(session.AuthMethodPassword, shared.ID{}): true,
	}
	if err := NewTenantRepository(&DB{DB: db}).Delete(ctx, erased); err != nil {
		t.Fatalf("delete organization: %v", err)
	}
	for id, active := range want {
		s, err := repo.GetByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if s.IsActive() != active {
			t.Errorf("%s session: active = %v, want %v", s.AuthMethod(), s.IsActive(), active)
		}
	}
}
