package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Revoked is final also for a request that read the sensor before it was
// revoked: its write is refused and nothing on the sensor changes.
func TestSensorUpdate_NeverUndoesARevocation(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping schema-level check")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	tenantID := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'revoked-final', $2)`,
		tenantID.String(), "revfin-"+tenantID.String()[28:]); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tenantID.String()) }()

	repo := NewSensorRepository(&DB{DB: db})
	a, err := sensor.NewSensor(tenantID, "revoked-final", sensor.SensorTypeWorker, "", nil, sensor.ExecutionModeStandalone)
	if err != nil {
		t.Fatal(err)
	}
	a.SetAPIKeyWithExpiry("hash-"+a.ID.String(), "rda_x", nil)
	if err := repo.Create(ctx, a); err != nil {
		t.Fatal(err)
	}
	read := func() *sensor.Sensor {
		t.Helper()
		got, err := repo.GetByID(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	activate, disable, rename, again := read(), read(), read(), read()

	revoke := read()
	revoke.Revoke("lost")
	if err := repo.Update(ctx, revoke); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	activate.Activate()
	disable.Disable("pause")
	rename.Name = "renamed"
	for name, late := range map[string]*sensor.Sensor{"activate": activate, "disable": disable, "rename": rename} {
		if err := repo.Update(ctx, late); !errors.Is(err, shared.ErrConflict) {
			t.Errorf("%s after the revocation: %v, want a conflict", name, err)
		}
	}
	if got := read(); got.Status != sensor.SensorStatusRevoked || got.Name != "revoked-final" {
		t.Errorf("sensor is %s %q, want it revoked and unchanged", got.Status, got.Name)
	}
	again.Revoke("twice")
	if err := repo.Update(ctx, again); err != nil {
		t.Errorf("revoking a revoked sensor: %v", err)
	}
	gone := *again
	gone.ID = shared.NewID()
	if err := repo.Update(ctx, &gone); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("unknown sensor: %v, want not found", err)
	}
}
