package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The two reads behind "This platform" for Tenable.sc: the sensor enrolled
// with the installer's organization enrollment token (in that organization
// only, approved or completed pairings only) and the organization count.
func TestBundledConnectorReads_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	admin := testdb.OpenAdmin(t)
	repo := NewSensorPairingRepository(&DB{DB: db})
	tenantA := seedTestTenant(ctx, t, db)
	tenantB := seedTestTenant(ctx, t, db)
	token, sensorA, sensorB := shared.NewID(), shared.NewID(), shared.NewID()

	conn, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, `SET session_replication_role = replica`); err != nil {
		t.Skipf("cannot plant rows with constraints off: %v", err)
	}
	plant := func(tenant, sensor shared.ID, status string) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, `INSERT INTO sensor_pairings (tenant_id, sensor_id, enrollment_token_id, mode, status,
			public_key, expires_at) VALUES ($1, $2, $3, 'forward', $4, decode(repeat('ab', 32), 'hex'), now() + interval '1 hour')`,
			tenant.String(), sensor.String(), token.String(), status); err != nil {
			t.Fatalf("plant pairing: %v", err)
		}
	}
	plant(tenantB, sensorB, "completed") // another organization, same token id
	if got, err := repo.SensorEnrolledWithToken(ctx, tenantA, token); err != nil || got != nil {
		t.Fatalf("before enrollment in A: %v %v (another organization's pairing must not count)", got, err)
	}
	plant(tenantA, sensorA, "denied")
	if got, err := repo.SensorEnrolledWithToken(ctx, tenantA, token); err != nil || got != nil {
		t.Fatalf("a denied pairing counted: %v %v", got, err)
	}
	plant(tenantA, sensorA, "completed")
	if got, err := repo.SensorEnrolledWithToken(ctx, tenantA, token); err != nil || got == nil || *got != sensorA {
		t.Fatalf("enrolled: %v %v", got, err)
	}
	if _, err := conn.ExecContext(ctx, `RESET session_replication_role`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), `DELETE FROM sensor_pairings WHERE enrollment_token_id = $1`, token.String())
	})

	n, err := NewTenantRepository(&DB{DB: db}).CountOrganizations(ctx)
	if err != nil || n < 2 {
		t.Fatalf("organizations: %d %v (two were seeded)", n, err)
	}
	var withSystem int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tenants`).Scan(&withSystem); err != nil {
		t.Fatal(err)
	}
	var system int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tenants WHERE id = '00000000-0000-0000-0000-000000000000'::uuid`).Scan(&system)
	if n != withSystem-system && system != 0 {
		t.Fatalf("the system tenant is counted: %d of %d", n, withSystem)
	}
}
