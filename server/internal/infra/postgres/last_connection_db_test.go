package postgres

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
)

const connectionTestDirectory = "11111111-2222-4333-8444-555555555555"

type connectionFixture struct {
	db            *sql.DB
	ips           *IdentityProviderRepository
	saml          *SAMLProviderRepository
	changes       *SSOChangeRepository
	tenants       *TenantRepository
	tenant, owner shared.ID
}

func newConnectionFixture(t *testing.T, label string) *connectionFixture {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	tenantID, owner, _ := seedSSOOrg(t, context.Background(), db, label)
	pg := &DB{DB: db}
	return &connectionFixture{db: db, ips: NewIdentityProviderRepository(pg), saml: NewSAMLProviderRepository(pg),
		changes: NewSSOChangeRepository(pg), tenants: NewTenantRepository(pg), tenant: tenantID, owner: owner}
}

func (f *connectionFixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := f.db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func (f *connectionFixture) require(t *testing.T, on bool) {
	t.Helper()
	f.exec(t, `UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{security}',
		jsonb_build_object('sso_enforced', $2::boolean), true) WHERE id = $1`, f.tenant.String(), on)
}

func (f *connectionFixture) addOIDC(t *testing.T, directory string) *identityprovider.IdentityProvider {
	t.Helper()
	id := shared.NewID().String()
	f.exec(t, `INSERT INTO tenant_identity_providers
		(id, tenant_id, provider, display_name, client_id, client_secret_encrypted, tenant_identifier, is_active)
		VALUES ($1, $2, 'entra_id', 'c', 'client', 'secret', $3, true)`, id, f.tenant.String(), directory)
	ip, err := f.ips.GetByID(context.Background(), f.tenant.String(), id)
	if err != nil {
		t.Fatal(err)
	}
	return ip
}

func (f *connectionFixture) samlConfig(enabled bool) *samlprovider.SAMLProvider {
	return samlprovider.Reconstruct(shared.NewID(), f.tenant, "https://idp.example.com/entity", "https://idp.example.com/sso",
		"certificate", nil, "viewer", false, enabled, time.Now(), time.Now())
}

func (f *connectionFixture) addSAML(t *testing.T) {
	t.Helper()
	if err := f.saml.Upsert(context.Background(), f.samlConfig(true)); err != nil {
		t.Fatal(err)
	}
}

// on counts the connections that are turned on.
func (f *connectionFixture) on(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.db.QueryRowContext(context.Background(), `
		SELECT (SELECT COUNT(*) FROM tenant_identity_providers WHERE tenant_id = $1 AND is_active)
		     + (SELECT COUNT(*) FROM saml_providers WHERE tenant_id = $1 AND enabled)`, f.tenant.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// approve stores a change that waits for an owner and approves it with write.
func (f *connectionFixture) approve(t *testing.T, kind ssochange.Kind, write ssochange.LiveWrite) error {
	t.Helper()
	ctx := context.Background()
	id := shared.NewID()
	if err := f.changes.Create(ctx, &ssochange.Change{ID: id, TenantID: f.tenant, Kind: kind, Status: ssochange.StatusPending,
		Payload: []byte("{}"), RequestedByEmail: "admin@example.test", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	err := f.changes.Approve(ctx, f.tenant, id, f.owner, write)
	if err != nil {
		if c, gerr := f.changes.Get(ctx, f.tenant, id); gerr != nil || c.Status != ssochange.StatusPending {
			t.Errorf("a refused change no longer waits: %+v %v", c, gerr)
		}
	}
	return err
}

func TestLastConnection_CannotBeRemovedWhileRequired(t *testing.T) {
	ctx := context.Background()
	type provider = identityprovider.IdentityProvider
	off := func(ip *provider) *provider {
		ip.SetActive(false)
		return ip
	}
	// Every write that can take the last working connection away.
	for name, tc := range map[string]struct {
		saml   bool
		remove func(*testing.T, *connectionFixture, *provider) error
	}{
		"delete OpenID Connect": {false, func(_ *testing.T, f *connectionFixture, ip *provider) error {
			return f.ips.Delete(ctx, f.tenant.String(), ip.ID())
		}},
		"turn off OpenID Connect": {false, func(_ *testing.T, f *connectionFixture, ip *provider) error {
			return f.ips.Update(ctx, off(ip))
		}},
		"approve turning off OpenID Connect": {false, func(t *testing.T, f *connectionFixture, ip *provider) error {
			return f.approve(t, ssochange.KindIdPUpdate, ssochange.LiveWrite{IdPUpdate: off(ip)})
		}},
		"delete SAML": {true, func(_ *testing.T, f *connectionFixture, _ *provider) error {
			return f.saml.Delete(ctx, f.tenant)
		}},
		"turn off SAML": {true, func(_ *testing.T, f *connectionFixture, _ *provider) error {
			return f.saml.Upsert(ctx, f.samlConfig(false))
		}},
		"approve turning off SAML": {true, func(t *testing.T, f *connectionFixture, _ *provider) error {
			return f.approve(t, ssochange.KindSAMLConfig, ssochange.LiveWrite{SAML: f.samlConfig(false)})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newConnectionFixture(t, "lastconn")
			var ip *provider
			if tc.saml {
				f.addSAML(t)
			} else {
				ip = f.addOIDC(t, connectionTestDirectory)
			}
			f.require(t, true)
			if err := tc.remove(t, f, ip); !errors.Is(err, identityprovider.ErrLastConnection) {
				t.Fatalf("got %v, want ErrLastConnection", err)
			}
			if n := f.on(t); n != 1 {
				t.Fatalf("%d connections on after a refusal, want 1", n)
			}

			// With another one it goes, and that other one is then the last.
			if tc.saml {
				ip = f.addOIDC(t, connectionTestDirectory)
			} else {
				f.addSAML(t)
				ip.SetActive(true)
			}
			if err := tc.remove(t, f, ip); err != nil {
				t.Fatalf("one of two: %v", err)
			}
			var err error
			if tc.saml {
				err = f.ips.Delete(ctx, f.tenant.String(), ip.ID())
			} else {
				err = f.saml.Delete(ctx, f.tenant)
			}
			if !errors.Is(err, identityprovider.ErrLastConnection) {
				t.Fatalf("the one left: %v, want ErrLastConnection", err)
			}
		})
	}

	t.Run("values that stop it from working", func(t *testing.T) {
		f := newConnectionFixture(t, "lastconn-values")
		ip := f.addOIDC(t, connectionTestDirectory)
		f.require(t, true)
		ip.SetTenantIdentifier("common") // the sign-in page offers no button for it
		if err := f.ips.Update(ctx, ip); !errors.Is(err, identityprovider.ErrLastConnection) {
			t.Fatalf("got %v, want ErrLastConnection", err)
		}
	})

	t.Run("without the requirement it goes", func(t *testing.T) {
		f := newConnectionFixture(t, "lastconn-free")
		ip := f.addOIDC(t, connectionTestDirectory)
		if err := f.ips.Delete(ctx, f.tenant.String(), ip.ID()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a connection the sign-in page does not offer is none", func(t *testing.T) {
		f := newConnectionFixture(t, "lastconn-broken")
		broken := f.addOIDC(t, "common")
		f.addSAML(t)
		f.require(t, true)
		if err := f.saml.Delete(ctx, f.tenant); !errors.Is(err, identityprovider.ErrLastConnection) {
			t.Fatalf("got %v, want ErrLastConnection", err)
		}
		// Removing the broken one takes nothing away.
		if err := f.ips.Delete(ctx, f.tenant.String(), broken.ID()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("an organization with none left can still tidy up", func(t *testing.T) {
		f := newConnectionFixture(t, "lastconn-none")
		ip := f.addOIDC(t, connectionTestDirectory)
		f.exec(t, `UPDATE tenant_identity_providers SET is_active = false WHERE id = $1`, ip.ID())
		f.require(t, true)
		if err := f.ips.Delete(ctx, f.tenant.String(), ip.ID()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("another organization's connection does not count", func(t *testing.T) {
		f, other := newConnectionFixture(t, "lastconn-a"), newConnectionFixture(t, "lastconn-b")
		ip := f.addOIDC(t, connectionTestDirectory)
		other.addOIDC(t, connectionTestDirectory)
		f.require(t, true)
		if err := f.ips.Delete(ctx, f.tenant.String(), ip.ID()); !errors.Is(err, identityprovider.ErrLastConnection) {
			t.Fatalf("got %v, want ErrLastConnection", err)
		}
	})
}

func TestLastConnection_TwoAtOnce(t *testing.T) {
	ctx := context.Background()
	atOnce := func(a, b func() error) (errA, errB error) {
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; errA = a() }()
		go func() { defer wg.Done(); <-start; errB = b() }()
		close(start)
		wg.Wait()
		return errA, errB
	}
	for range 20 {
		f := newConnectionFixture(t, "lastconn-race")
		ip := f.addOIDC(t, connectionTestDirectory)
		f.addSAML(t)
		f.require(t, true)
		a, b := atOnce(func() error { return f.ips.Delete(ctx, f.tenant.String(), ip.ID()) },
			func() error { return f.saml.Delete(ctx, f.tenant) })
		if (a == nil) == (b == nil) || f.on(t) != 1 {
			t.Fatalf("removed at once: %v and %v, %d left", a, b, f.on(t))
		}
		for _, err := range []error{a, b} {
			if err != nil && !errors.Is(err, identityprovider.ErrLastConnection) {
				t.Fatalf("refused with %v", err)
			}
		}
	}
	// Removing the only one while the requirement is turned on.
	type security struct {
		SSOEnforced bool `json:"sso_enforced"`
	}
	for range 20 {
		f := newConnectionFixture(t, "lastconn-on")
		ip := f.addOIDC(t, connectionTestDirectory)
		removed, required := atOnce(func() error { return f.ips.Delete(ctx, f.tenant.String(), ip.ID()) },
			func() error {
				return f.tenants.UpdateSettingsSection(ctx, f.tenant, "security", nil, false, security{SSOEnforced: true})
			})
		if (removed == nil) == (required == nil) {
			t.Fatalf("removed: %v, required: %v; exactly one may happen", removed, required)
		}
	}
}
