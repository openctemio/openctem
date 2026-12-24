package integration

// Migration lookup_jobs_dns_posture: DNS posture jobs are admitted after up and
// refused after down; down removes open ones and no certificate lookup.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationLookupJobsDNSPosture(t *testing.T) {
	const dir = "../../migrations"
	ctx := context.Background()
	db := testdb.PrivateDatabase(t, "miglookupdns", dir)
	v := testdb.MigrationVersion(t, dir, "lookup_jobs_dns_posture")
	validate := testdb.MigrationVersion(t, dir, "lookup_jobs_dns_posture_validate")
	const tenant = "a1111111-1111-4111-8111-1111111115c1"
	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'a', 'mig-lookup-dns')`, tenant); err != nil {
		t.Fatal(err)
	}
	insert := func(capability string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO sensor_lookup_jobs (id, tenant_id, capability, tool, target, input, expires_at)
			VALUES (gen_random_uuid(), $1, $2, 't', 'example.com', '{}', now() + interval '1 hour')`, tenant, capability)
		return err
	}
	for _, c := range []string{"lookup.ct@1", "check.dns_posture@1"} {
		if err := insert(c); err != nil {
			t.Fatalf("%s refused: %v", c, err)
		}
	}
	if err := insert("scan.ports@1"); err == nil {
		t.Fatal("any capability is admitted")
	}
	testdb.Migrate(t, db, dir, validate, validate, true)
	testdb.Migrate(t, db, dir, v, v, true)
	var left string
	if err := db.QueryRowContext(ctx, `SELECT string_agg(capability, ',') FROM sensor_lookup_jobs WHERE tenant_id = $1`, tenant).Scan(&left); err != nil || left != "lookup.ct@1" {
		t.Fatalf("down left %q (%v)", left, err)
	}
	if err := insert("check.dns_posture@1"); err == nil {
		t.Fatal("down still admits DNS posture")
	}
	testdb.Migrate(t, db, dir, v, v, false)
	testdb.Migrate(t, db, dir, validate, validate, false)
	if err := insert("check.dns_posture@1"); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
