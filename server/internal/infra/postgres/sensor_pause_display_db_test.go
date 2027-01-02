package postgres

import (
	"context"
	"testing"
	"time"
)

// The database says when a pause is over, before the periodic job cleared it:
// a sensor read after the end is not paused, even on an API replica whose
// clock is behind.
func TestSensorRead_EndedPauseByDatabaseClock(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewSensorRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	ended := seedZoneSensor(ctx, t, db, &tenant, "ended", zoneSensorOpts{})
	held := seedZoneSensor(ctx, t, db, &tenant, "held", zoneSensorOpts{})
	pauseSensorSQL(ctx, t, db, ended, "NOW() - interval '1 minute'")
	pauseSensorSQL(ctx, t, db, held, "NOW() + interval '1 hour'")

	behind := time.Now().Add(-time.Hour)
	a, err := repo.GetByID(ctx, ended)
	if err != nil {
		t.Fatal(err)
	}
	if a.IsPaused(behind) {
		t.Error("the ended pause still counts")
	}
	b, err := repo.GetByID(ctx, held)
	if err != nil {
		t.Fatal(err)
	}
	if !b.IsPaused(time.Now()) || b.PausedUntil == nil {
		t.Error("the running pause is lost")
	}
}

// A zone whose only sensor is paused says how many are paused; a pause that
// ended counts for nothing.
func TestScanZoneRepository_CoveragePausedSensors(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	zones := NewScanZoneRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	z := newTestZone(t, tenant, "dc", false, "10.9.0.0/16")
	if err := zones.Create(ctx, z); err != nil {
		t.Fatal(err)
	}
	id := seedZoneSensor(ctx, t, db, &tenant, "only", zoneSensorOpts{})
	if err := zones.AssignSensor(ctx, tenant, z.ID, id, nil); err != nil {
		t.Fatal(err)
	}
	check := func(when string, healthy, paused int) {
		t.Helper()
		cov, err := zones.Coverage(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		got := cov.Zones[0]
		if got.HealthySensors != healthy || got.PausedSensors != paused {
			t.Errorf("%s: healthy %d, paused %d; want %d and %d", when, got.HealthySensors, got.PausedSensors, healthy, paused)
		}
	}
	check("before", 1, 0)
	pauseSensorSQL(ctx, t, db, id, "NULL")
	check("paused", 0, 1)
	pauseSensorSQL(ctx, t, db, id, "NOW() - interval '1 second'")
	check("ended", 1, 0)
}
