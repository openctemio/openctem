package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The sensor-health controller skips a suspended organization's sensors, as
// the rest of its scheduled work (docs/architecture/organization-suspension.md):
// they are refused at authentication, so going silent is the suspension, not
// an outage. Active organizations' sensors and shared sensors are still
// watched, on both the full and the by-id listing. Requires DATABASE_URL.
func TestListLivenessCandidates_SkipsSuspendedOrganizations(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	defer lockGlobalSweep(ctx, t, db)()
	repo := &SensorRepository{db: &DB{DB: db}}

	seen := time.Now().Add(-10 * time.Minute)
	active := seedTestTenant(ctx, t, db)
	suspended := seedTestTenant(ctx, t, db)
	if _, err := db.ExecContext(ctx, `UPDATE tenants SET status = 'suspended', suspended_at = NOW() WHERE id = $1`, suspended.String()); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	activeSensor := seedSensor(ctx, t, db, active, "online", &seen, "nuclei", 0)
	suspendedSensor := seedSensor(ctx, t, db, suspended, "online", &seen, "nuclei", 0)
	sharedSensor := shared.NewID()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO sensors (id, tenant_id, scope, name, type, status, health, api_key_hash, api_key_prefix, execution_mode, max_concurrent_jobs, last_seen_at)
		 VALUES ($1, NULL, 'instance', $2, 'sensor', 'active', 'online', $3, $4, 'daemon', 5, $5)`,
		sharedSensor.String(), "shared probe "+sharedSensor.String(), "hash-"+sharedSensor.String(), sharedSensor.String()[:8], seen); err != nil {
		t.Fatalf("seed shared sensor: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM sensors WHERE id = $1`, sharedSensor.String())
	})

	_, all, err := repo.ListLivenessCandidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, byID, err := repo.ListLivenessCandidatesByIDForPlatform(ctx, []shared.ID{activeSensor, suspendedSensor, sharedSensor})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		where, name string
		got, want   bool
	}{
		{"full", "active organization's sensor", listed(all, activeSensor), true},
		{"full", "shared sensor", listed(all, sharedSensor), true},
		{"full", "suspended organization's sensor", listed(all, suspendedSensor), false},
		{"by id", "active organization's sensor", listed(byID, activeSensor), true},
		{"by id", "shared sensor", listed(byID, sharedSensor), true},
		{"by id", "suspended organization's sensor", listed(byID, suspendedSensor), false},
	} {
		if c.got != c.want {
			t.Errorf("%s listing: %s listed = %v, want %v", c.where, c.name, c.got, c.want)
		}
	}

	// Lifted: the sensor is watched again.
	if _, err := db.ExecContext(ctx, `UPDATE tenants SET status = 'active', suspended_at = NULL WHERE id = $1`, suspended.String()); err != nil {
		t.Fatal(err)
	}
	if _, all, _ = repo.ListLivenessCandidates(ctx); !listed(all, suspendedSensor) {
		t.Fatal("a lifted organization's sensor is not watched again")
	}
}

func listed(cands []sensor.LivenessCandidate, id shared.ID) bool {
	_, ok := findCandidate(cands, id)
	return ok
}
