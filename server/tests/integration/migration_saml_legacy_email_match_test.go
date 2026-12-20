package integration

// Migration saml_legacy_email_match and the repository on top of it: a SAML
// configuration that exists at the upgrade no longer finds people by email
// (legacy_email_match false), nor does one created afterwards; saving any
// configuration clears a flag set by hand; configurations of other
// organizations are not touched. Down removes the
// column; up again is metadata-only.
//
// Runs on a private database: everything up to the migration before, seed,
// up, down, up.

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestMigrationSAMLLegacyEmailMatch(t *testing.T) {
	const dir = "../../migrations"
	v := testdb.MigrationVersion(t, dir, "saml_legacy_email_match")
	db := testdb.PrivateDatabase(t, "migsamlemail", dir)
	testdb.Migrate(t, db, dir, v, v, true)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const (
		tenantOld   = "a1111111-1111-4111-8111-111111111112" // configured before the upgrade
		tenantOther = "b2222222-2222-4222-8222-222222222223" // configured before, never saved again
		tenantNew   = "c3333333-3333-4333-8333-333333333334" // configures SAML after the upgrade
		cfgOld      = "e1111111-1111-4111-8111-111111111112"
		cfgOther    = "e2222222-2222-4222-8222-222222222223"
	)
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Old', 'mig-email-old'), ($2, 'Other', 'mig-email-other'), ($3, 'New', 'mig-email-new')`,
		tenantOld, tenantOther, tenantNew)
	exec(`INSERT INTO saml_providers (id, tenant_id, idp_entity_id, idp_sso_url, idp_certificate, enabled)
		VALUES ($1, $2, 'https://idp.example.com/old', 'https://idp.example.com/sso', 'pem', true),
		       ($3, $4, 'https://idp.example.com/other', 'https://idp.example.com/sso', 'pem', true)`,
		cfgOld, tenantOld, cfgOther, tenantOther)

	testdb.Migrate(t, db, dir, v, v, false)
	repo := postgres.NewSAMLProviderRepository(&postgres.DB{DB: db})
	get := func(tenant string) *samlprovider.SAMLProvider {
		t.Helper()
		p, err := repo.GetByTenant(ctx, shared.MustIDFromString(tenant))
		if err != nil {
			t.Fatalf("get %s: %v", tenant, err)
		}
		return p
	}
	if get(tenantOld).LegacyEmailMatch() || get(tenantOther).LegacyEmailMatch() {
		t.Fatal("configurations that existed at the upgrade must require a stable subject too")
	}

	// A configuration created after the upgrade never has it.
	fresh := samlprovider.New(shared.NewID(), shared.MustIDFromString(tenantNew), "https://idp.example.com/new",
		"https://idp.example.com/sso", "pem")
	if err := repo.Upsert(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if get(tenantNew).LegacyEmailMatch() {
		t.Fatal("a new configuration must require a stable subject")
	}
	// An operator who turned the email rule on by hand loses it on the next
	// saved change, for that organization only.
	if _, err := db.ExecContext(ctx, `UPDATE saml_providers SET legacy_email_match = true WHERE tenant_id IN ($1, $2)`,
		tenantOld, tenantOther); err != nil {
		t.Fatal(err)
	}
	old := get(tenantOld)
	old.SetEnabled(true)
	if err := repo.Upsert(ctx, old); err != nil {
		t.Fatal(err)
	}
	if get(tenantOld).LegacyEmailMatch() {
		t.Fatal("a saved configuration must no longer find people by email")
	}
	if !get(tenantOther).LegacyEmailMatch() {
		t.Fatal("saving one organization's configuration changed another's")
	}
	if got := get(tenantOld).UpdatedAt(); time.Since(got) > time.Hour {
		t.Fatalf("updated_at not refreshed: %v", got)
	}

	testdb.Migrate(t, db, dir, v, v, true)
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'saml_providers' AND column_name = 'legacy_email_match'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("down left the column: %d %v", n, err)
	}
	testdb.Migrate(t, db, dir, v, v, false)
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM saml_providers WHERE legacy_email_match`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("up again: no existing configuration may read true (%d, %v)", n, err)
	}
}
