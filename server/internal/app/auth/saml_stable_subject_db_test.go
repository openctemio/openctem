package auth

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The SAML stable-subject rule against the real users, identities and
// memberships tables: a member whose SAML subject is recorded is never
// opened by an email-only assertion or by another subject; the first
// sign-in with a persistent NameID records it; a subject recorded in one
// organization opens nothing in another.
func TestSAMLStableSubject_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer sqlDB.Close()
	ctx := context.Background()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Skipf("cannot reach test DB: %v", err)
	}
	db := &postgres.DB{DB: sqlDB}
	users := postgres.NewUserRepository(db)
	identities := postgres.NewUserIdentityRepository(db)
	tenants := postgres.NewTenantRepository(db)
	cfg := config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!", AccessTokenDuration: time.Minute,
		RefreshTokenDuration: time.Hour, SessionDuration: time.Hour}
	sso := NewSSOService(nil, tenants, users, postgres.NewSessionRepository(sqlDB), postgres.NewRefreshTokenRepository(sqlDB),
		nil, cfg, logger.NewNop())
	sso.SetIdentityRepo(identities)
	sso.SetTenantMemberRepo(tenants)
	sso.SetDomainVerifier(anyDomainVerified{})
	sso.SetOrganizationSignInStore(users)

	suffix := uniqueSuffix()
	newUser := func(t *testing.T, local string) *userdom.User {
		t.Helper()
		u, err := userdom.NewProvisionedLocalUser(local+"-"+suffix+"@corp.example", "Member")
		if err != nil {
			t.Fatal(err)
		}
		u.VerifyEmail()
		if err := users.Create(ctx, u); err != nil {
			t.Fatalf("create user: %v", err)
		}
		t.Cleanup(func() {
			for _, q := range []string{`DELETE FROM user_identities WHERE user_id = $1`, `DELETE FROM refresh_tokens WHERE user_id = $1`,
				`DELETE FROM sessions WHERE user_id = $1`, `DELETE FROM tenant_members WHERE user_id = $1`, `DELETE FROM users WHERE id = $1`} {
				_, _ = sqlDB.ExecContext(ctx, q, u.ID().String())
			}
		})
		return u
	}
	newOrg := func(t *testing.T, owner *userdom.User, tag string) *tenantdom.Tenant {
		t.Helper()
		org, err := tenantdom.NewTenant("SAML "+tag, "saml-"+tag+"-"+suffix[24:], owner.ID().String())
		if err != nil {
			t.Fatal(err)
		}
		m, _ := tenantdom.NewOwnerMembership(owner.ID(), org.ID())
		if err := tenants.CreateWithOwner(ctx, org, m); err != nil {
			t.Fatalf("create org: %v", err)
		}
		t.Cleanup(func() {
			for _, q := range []string{`UPDATE users SET sso_tenant_id = NULL WHERE sso_tenant_id = $1`,
				`DELETE FROM user_identities WHERE scope_tenant_id = $1`, `DELETE FROM refresh_tokens WHERE tenant_id = $1`,
				`DELETE FROM sessions WHERE tenant_id = $1`, `DELETE FROM tenant_members WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
				_, _ = sqlDB.ExecContext(ctx, q, org.ID().String())
			}
		})
		return org
	}
	key := func(org *tenantdom.Tenant, subject string) useridentity.Key {
		id := org.ID()
		return useridentity.Key{Issuer: "https://idp.corp.example/saml", Subject: subject, ScopeTenantID: &id}
	}
	login := func(org *tenantdom.Tenant, email string, k useridentity.Key) error {
		_, err := sso.completeFederatedLogin(ctx, org, email, "Name", "viewer", false, federatedBinding{}, k, "")
		return err
	}

	owner := newUser(t, "owner")
	orgA := newOrg(t, owner, "a")
	orgB := newOrg(t, owner, "b")
	// The alice: a password-less admin of org A, never signed in with SAML.
	alice := newUser(t, "admin")
	vm, _ := tenantdom.NewMembership(alice.ID(), orgA.ID(), tenantdom.RoleAdmin, nil)
	if err := tenants.CreateMembership(ctx, vm); err != nil {
		t.Fatal(err)
	}

	// Upgrade path on an older connection: the email still finds the unbound
	// member, and binds nothing.
	if err := login(orgA, alice.Email(), useridentity.Key{}); err != nil {
		t.Fatalf("older connection, unbound member: %v", err)
	}
	// The first sign-in with a persistent NameID records the subject.
	if err := login(orgA, alice.Email(), key(orgA, "nid-alice")); err != nil {
		t.Fatalf("first persistent sign-in: %v", err)
	}
	idents, err := identities.ListByUser(ctx, alice.ID())
	if err != nil || len(idents) != 1 || idents[0].Key.Subject != "nid-alice" || *idents[0].Key.ScopeTenantID != orgA.ID() {
		t.Fatalf("subject not recorded in org A: %+v %v", idents, err)
	}

	// Sign-ins at org A identity provider that name alice email.
	if err := login(orgA, alice.Email(), useridentity.Key{}); !errors.Is(err, ErrFederatedIdentityConflict) {
		t.Fatalf("email-only assertion after the subject was recorded: %v", err)
	}
	if err := login(orgA, alice.Email(), key(orgA, "nid-other")); !errors.Is(err, ErrFederatedIdentityConflict) {
		t.Fatalf("another subject with the alice's email: %v", err)
	}
	if idents, _ := identities.ListByUser(ctx, alice.ID()); len(idents) != 1 {
		t.Fatalf("a refused attempt changed the bindings: %+v", idents)
	}

	// Cross-organization: org A's subject presented to org B is refused, and
	// org B's identity provider naming org A's member opens nothing (the
	// alice is not a member of B).
	if err := login(orgB, alice.Email(), key(orgA, "nid-alice")); !errors.Is(err, ErrSSOFederatedNotMember) {
		t.Fatalf("org A's subject at org B: %v", err)
	}
	if err := login(orgB, alice.Email(), key(orgB, "nid-alice")); !errors.Is(err, ErrSSOFederatedNotMember) {
		t.Fatalf("org B's IdP naming org A's member: %v", err)
	}

	// The alice's own subject still signs in to org A.
	if err := login(orgA, alice.Email(), key(orgA, "nid-alice")); err != nil {
		t.Fatalf("the recorded subject was refused: %v", err)
	}
}
