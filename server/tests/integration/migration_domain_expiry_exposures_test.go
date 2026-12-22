package integration

// Migration domain_expiry_exposures: both types are admitted after up,
// refused after down (down removes their exposures first and no other), and
// every type the domain knows stays admitted.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
)

func TestMigrationDomainExpiryExposures(t *testing.T) {
	const dir = "../../migrations"
	ctx := context.Background()
	db := testdb.PrivateDatabase(t, "migdomexpiry", dir)
	v := testdb.MigrationVersion(t, dir, "domain_expiry_exposures")
	validate := testdb.MigrationVersion(t, dir, "domain_expiry_exposures_validate")
	const tenant = "a1111111-1111-4111-8111-1111111114b1"
	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'a', 'mig-domexp-a')`, tenant); err != nil {
		t.Fatal(err)
	}
	insert := func(fp string, typ exposure.EventType) error {
		_, err := db.ExecContext(ctx, `INSERT INTO exposure_events (tenant_id, event_type, title, fingerprint, source, severity, state)
			VALUES ($1, $2, 't', $3, 'domain_registration', 'high', 'active')`, tenant, string(typ), fp)
		return err
	}
	all := exposure.AllEventTypes()
	for _, typ := range all {
		if err := insert("before-"+string(typ), typ); err != nil {
			t.Errorf("%s refused: %v", typ, err)
		}
	}
	testdb.Migrate(t, db, dir, validate, validate, true)
	testdb.Migrate(t, db, dir, v, v, true)
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM exposure_events WHERE tenant_id = $1`, tenant).Scan(&n); err != nil || n != len(all)-2 {
		t.Fatalf("down left %d of %d exposures (%v)", n, len(all), err)
	}
	types := []exposure.EventType{exposure.EventTypeDomainExpiring, exposure.EventTypeDomainExpired}
	for _, typ := range types {
		if err := insert("down-"+string(typ), typ); err == nil {
			t.Errorf("down still admits %s", typ)
		}
	}
	testdb.Migrate(t, db, dir, v, v, false)
	testdb.Migrate(t, db, dir, validate, validate, false)
	for _, typ := range types {
		if err := insert("up-"+string(typ), typ); err != nil {
			t.Errorf("up refuses %s: %v", typ, err)
		}
	}
}
