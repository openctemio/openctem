package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const connectionTestIssuer = "https://login.microsoftonline.com/" + connectionTestDirectory + "/v2.0"

type memberWays struct {
	role, status               string
	password, twoFactor        bool
	directory, google, viaSAML bool
}

// member adds an account to the organization with the given ways to sign in.
func (f *connectionFixture) member(t *testing.T, w memberWays) shared.ID {
	t.Helper()
	id := shared.NewID()
	f.exec(t, `INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.test', 'm')`, id.String())
	t.Cleanup(func() { _, _ = f.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id.String()) })
	if w.password {
		f.exec(t, `UPDATE users SET password_hash = 'x' WHERE id = $1`, id.String())
	}
	if w.twoFactor {
		f.exec(t, `INSERT INTO user_mfa (user_id, enabled) VALUES ($1, true)`, id.String())
	}
	identity := func(issuer, source string, scope any) {
		f.exec(t, `INSERT INTO user_identities (user_id, issuer, subject, scope_tenant_id, source) VALUES ($1::uuid, $2, $1::text, $3, $4)`,
			id.String(), issuer, scope, source)
	}
	if w.directory {
		identity(connectionTestIssuer, "sso", nil)
	}
	if w.google {
		identity("https://accounts.google.com", "social", nil)
	}
	if w.viaSAML {
		identity("https://idp.example.com/entity", "sso", f.tenant.String())
	}
	f.join(t, id, w)
	return id
}

func (f *connectionFixture) join(t *testing.T, id shared.ID, w memberWays) {
	t.Helper()
	role, status := w.role, w.status
	if role == "" {
		role = "member"
	}
	if status == "" {
		status = "active"
	}
	f.exec(t, `INSERT INTO tenant_members (user_id, tenant_id, role, status) VALUES ($1, $2, $3, $4)`, id.String(), f.tenant.String(), role, status)
}

func (f *connectionFixture) usage(t *testing.T, q identityprovider.UsageQuery) identityprovider.ConnectionUsage {
	t.Helper()
	q.TenantID = f.tenant
	got, err := NewConnectionUsageRepository(&DB{DB: f.db}).ConnectionUsage(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestConnectionUsage_OwnOrganizationOnly(t *testing.T) {
	f, other := newConnectionFixture(t, "usage-a"), newConnectionFixture(t, "usage-b")
	entra := f.addOIDC(t, connectionTestDirectory)
	theirs := other.addOIDC(t, connectionTestDirectory)
	f.addSAML(t)
	var samlID string
	if err := f.db.QueryRowContext(context.Background(), `SELECT id FROM saml_providers WHERE tenant_id = $1`, f.tenant.String()).Scan(&samlID); err != nil {
		t.Fatal(err)
	}

	// The fixture's owner and administrator have no way to sign in at all.
	f.member(t, memberWays{directory: true})                      // no other way
	f.member(t, memberWays{directory: true, password: true})      // a password
	f.member(t, memberWays{directory: true, viaSAML: true})       // the other connection
	f.member(t, memberWays{directory: true, google: true})        // the Google button
	f.member(t, memberWays{password: true})                       // never used it
	f.member(t, memberWays{directory: true, status: "suspended"}) // cannot get in anyway
	f.member(t, memberWays{role: "owner", directory: true})       // no other way
	f.member(t, memberWays{role: "owner", password: true})        // still gets in
	for range 3 {
		other.member(t, memberWays{directory: true}) // same directory, another organization
	}
	// A SAML identity of the other organization is no way into this one.
	both := other.member(t, memberWays{directory: true, viaSAML: true})
	f.join(t, both, memberWays{})

	want := identityprovider.ConnectionUsage{Members: 10, CanSignIn: 6, MayLoseAccess: 4, OwnersStillIn: 1, Owners: 3}
	if got := f.usage(t, identityprovider.UsageQuery{ConnectionID: entra.ID()}); got != want {
		t.Errorf("Google sign-in off: %+v, want %+v", got, want)
	}
	want.MayLoseAccess = 3
	if got := f.usage(t, identityprovider.UsageQuery{ConnectionID: entra.ID(), SocialGoogle: true}); got != want {
		t.Errorf("Google sign-in on: %+v, want %+v", got, want)
	}
	if got := f.usage(t, identityprovider.UsageQuery{ConnectionID: samlID}); got.CanSignIn != 1 || got.MayLoseAccess != 0 || got.Members != 10 {
		t.Errorf("SAML: %+v, want 1 who can sign in, 0 who may lose access, 10 members", got)
	}

	repo := NewConnectionUsageRepository(&DB{DB: f.db})
	for name, id := range map[string]string{"another organization's": theirs.ID(), "unknown": shared.NewID().String(), "malformed": "not-an-id"} {
		if got, err := repo.ConnectionUsage(context.Background(), identityprovider.UsageQuery{TenantID: f.tenant, ConnectionID: id}); !errors.Is(err, identityprovider.ErrNotFound) {
			t.Errorf("%s connection: %+v %v, want not found", name, got, err)
		}
	}
}

// When single sign-on is required, a password opens the organization for
// owners only, and only with two-factor.
func TestConnectionUsage_WhenRequired(t *testing.T) {
	f := newConnectionFixture(t, "usage-required")
	entra := f.addOIDC(t, connectionTestDirectory)
	f.require(t, true)
	f.member(t, memberWays{directory: true, password: true, twoFactor: true})
	f.member(t, memberWays{role: "owner", directory: true, password: true})
	f.member(t, memberWays{role: "owner", directory: true, password: true, twoFactor: true})
	want := identityprovider.ConnectionUsage{Members: 5, CanSignIn: 3, MayLoseAccess: 2, OwnersStillIn: 1, Owners: 3, Required: true}
	if got := f.usage(t, identityprovider.UsageQuery{ConnectionID: entra.ID()}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	// As if it were not required, a member's password and an owner's are a way in.
	free := want
	free.MayLoseAccess, free.OwnersStillIn = 0, 2
	if got := f.usage(t, identityprovider.UsageQuery{ConnectionID: entra.ID(), AsIfNotRequired: true}); got != free {
		t.Errorf("as if not required: %+v, want %+v", got, free)
	}
	// Another connection that is turned off is no other way.
	f.addSAML(t)
	f.exec(t, `UPDATE saml_providers SET enabled = false WHERE tenant_id = $1`, f.tenant.String())
	f.member(t, memberWays{directory: true, viaSAML: true})
	want.Members, want.CanSignIn, want.MayLoseAccess = 6, 4, 3
	if got := f.usage(t, identityprovider.UsageQuery{ConnectionID: entra.ID()}); got != want {
		t.Errorf("the other connection is off: %+v, want %+v", got, want)
	}
}

func TestConnectionUsage_TenThousandMembers(t *testing.T) {
	f := newConnectionFixture(t, "usage-large")
	entra := f.addOIDC(t, connectionTestDirectory)
	tag := f.tenant.String()
	t.Cleanup(func() { _, _ = f.db.ExecContext(context.Background(), `DELETE FROM users WHERE name = $1`, tag) })
	f.exec(t, `INSERT INTO users (id, email, name, password_hash)
		SELECT md5($1::text || g)::uuid, md5($1::text || g) || '@example.test', $1::text, CASE WHEN g % 2 = 0 THEN 'x' END
		FROM generate_series(1, 10000) g`, tag)
	f.exec(t, `INSERT INTO tenant_members (user_id, tenant_id, role)
		SELECT id, $1::text::uuid, 'member' FROM users WHERE name = $1::text`, tag)
	f.exec(t, `INSERT INTO user_identities (user_id, issuer, subject, source)
		SELECT id, $2, id::text, 'sso' FROM users WHERE name = $1`, tag, connectionTestIssuer)
	f.exec(t, `ANALYZE users, tenant_members, user_identities`)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	got, err := NewConnectionUsageRepository(&DB{DB: f.db}).ConnectionUsage(ctx, identityprovider.UsageQuery{TenantID: f.tenant, ConnectionID: entra.ID()})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("10,000 members counted in %s", time.Since(start))
	if want := (identityprovider.ConnectionUsage{Members: 10002, CanSignIn: 10000, MayLoseAccess: 5000, Owners: 1}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
}
