package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The sensor delete carries the tenant in the statement: another tenant's
// id, or a shared sensor's, is not found and stays; the owner's delete
// works. Requires DATABASE_URL.
func TestSensorDelete_TenantScoped(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := &SensorRepository{db: &DB{DB: db}}

	owner := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	id := seedSensor(ctx, t, db, owner, "online", nil, "nuclei", 0)
	sharedID := shared.NewID()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO sensors (id, tenant_id, scope, name, type, status, health, api_key_hash, api_key_prefix, execution_mode, max_concurrent_jobs)
		 VALUES ($1, NULL, 'instance', $2, 'sensor', 'active', 'online', $3, $4, 'daemon', 5)`,
		sharedID.String(), "shared "+sharedID.String(), "hash-"+sharedID.String(), sharedID.String()[:8]); err != nil {
		t.Fatalf("seed shared sensor: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM sensors WHERE id = $1`, sharedID.String())
	})

	exists := func(sid shared.ID) bool {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sensors WHERE id = $1`, sid.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}

	if err := repo.Delete(ctx, other, id); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("delete with another tenant: %v, want not found", err)
	}
	if !exists(id) {
		t.Fatal("another tenant deleted the sensor")
	}
	if err := repo.Delete(ctx, owner, sharedID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("a tenant deleting a shared sensor: %v, want not found", err)
	}
	if !exists(sharedID) {
		t.Fatal("a tenant deleted a shared sensor")
	}
	if err := repo.Delete(ctx, owner, id); err != nil {
		t.Fatalf("owner delete: %v", err)
	}
	if exists(id) {
		t.Fatal("the owner's delete left the sensor")
	}
}
