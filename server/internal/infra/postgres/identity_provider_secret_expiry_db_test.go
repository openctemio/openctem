package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The stored day and notice level of a client secret: read back, listed for
// the sweep only while active, kept through unrelated changes, reset with the
// secret or the day, and written for one organization only.
func TestSecretExpiryStore_DB(t *testing.T) {
	if testdb.URL() == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw := testdb.PrivateDatabase(t, "idp_secret_expiry", "../../../migrations")
	ctx := context.Background()
	repo := NewIdentityProviderRepository(&DB{DB: raw})
	day := func(s string) *time.Time {
		d, err := time.Parse(time.DateOnly, s)
		if err != nil {
			t.Fatal(err)
		}
		return &d
	}
	add := func(slug string, p identityprovider.Provider, expires *time.Time, active bool) *identityprovider.IdentityProvider {
		org := shared.NewID().String()
		if _, err := raw.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, org, slug); err != nil {
			t.Fatal(err)
		}
		ip := identityprovider.New(shared.NewID().String(), org, p, slug, "client", "enc-1")
		ip.SetClientSecretExpiresOn(expires)
		ip.SetActive(active)
		if err := repo.Create(ctx, ip); err != nil {
			t.Fatal(err)
		}
		return ip
	}
	soon := add("idp-soon", identityprovider.ProviderEntraID, day("2027-03-31"), true)
	add("idp-later", identityprovider.ProviderOkta, day("2028-03-31"), true)
	add("idp-off", identityprovider.ProviderOkta, day("2027-03-01"), false)
	add("idp-unknown", identityprovider.ProviderOkta, nil, true)

	list := func(after string) []identityprovider.SecretExpiryRecord {
		t.Helper()
		recs, err := repo.ListExpiringSecrets(ctx, *day("2027-03-31"), after, 10)
		if err != nil {
			t.Fatal(err)
		}
		return recs
	}
	recs := list("")
	if len(recs) != 1 || recs[0].ID != soon.ID() || recs[0].TenantID != soon.TenantID() || recs[0].NoticeDays != nil ||
		!recs[0].ExpiresOn.Equal(*day("2027-03-31")) {
		t.Fatalf("listed %+v, want only the active one that expires by then", recs)
	}
	if got := list(soon.ID()); len(got) != 0 {
		t.Fatalf("the next page repeats: %+v", got)
	}

	notice := func() *int {
		t.Helper()
		got := list("")
		if len(got) != 1 {
			t.Fatalf("listed %+v", got)
		}
		return got[0].NoticeDays
	}
	if err := repo.SetSecretExpiryNotice(ctx, shared.NewID().String(), soon.ID(), 7); err != nil {
		t.Fatal(err)
	}
	if notice() != nil {
		t.Fatal("another organization's id changed the notice")
	}
	mark := func() {
		t.Helper()
		if err := repo.SetSecretExpiryNotice(ctx, soon.TenantID(), soon.ID(), 7); err != nil {
			t.Fatal(err)
		}
		if n := notice(); n == nil || *n != 7 {
			t.Fatalf("notice = %v, want 7", n)
		}
	}
	change := func(f func(*identityprovider.IdentityProvider)) {
		t.Helper()
		ip, err := repo.GetByID(ctx, soon.TenantID(), soon.ID())
		if err != nil {
			t.Fatal(err)
		}
		if d := ip.ClientSecretExpiresOn(); d == nil {
			t.Fatal("the day was not read back")
		}
		f(ip)
		if err := repo.Update(ctx, ip); err != nil {
			t.Fatal(err)
		}
	}
	mark()
	change(func(ip *identityprovider.IdentityProvider) { ip.SetDisplayName("Renamed") })
	if n := notice(); n == nil || *n != 7 {
		t.Fatalf("an unrelated change reset the notice: %v", n)
	}
	change(func(ip *identityprovider.IdentityProvider) { ip.SetClientSecretEncrypted("enc-2") })
	if notice() != nil {
		t.Fatal("a new secret kept the old notice")
	}
	mark()
	change(func(ip *identityprovider.IdentityProvider) { ip.SetClientSecretExpiresOn(day("2027-03-30")) })
	if notice() != nil {
		t.Fatal("a new day kept the old notice")
	}
}
