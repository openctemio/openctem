package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A paused sensor gets no new work on any path that hands out or plans a
// job; a sensor of the same organization that is not paused still does, and
// a pause whose end time has passed no longer counts even though no
// periodic job has cleared it. Requires DATABASE_URL (CI applies every
// migration first).

// pauseSensorSQL pauses sensor; end is an SQL expression ("NULL" for a pause
// with no end).
func pauseSensorSQL(ctx context.Context, t *testing.T, db *sql.DB, sensor shared.ID, end string) {
	t.Helper()
	if _, err := db.ExecContext(ctx,
		`UPDATE sensors SET paused_at = NOW(), paused_until = `+end+` WHERE id = $1`, sensor.String()); err != nil {
		t.Fatalf("pause sensor: %v", err)
	}
}

func TestClaim_PausedSensorGetsNoNewWork(t *testing.T) {
	for _, end := range []string{"NULL", "NOW() + interval '1 hour'"} {
		t.Run(end, func(t *testing.T) {
			sqlDB := openSensorDB(t)
			ctx := context.Background()
			repo := NewCommandRepository(&DB{DB: sqlDB})
			tenant := seedTestTenant(ctx, t, sqlDB)

			paused := seedZoneSensor(ctx, t, sqlDB, &tenant, "paused", zoneSensorOpts{tools: []string{"nuclei"}})
			other := seedZoneSensor(ctx, t, sqlDB, &tenant, "other", zoneSensorOpts{tools: []string{"nuclei"}})
			pool := createZoneCommand(ctx, t, repo, tenant, nil, nil, "nuclei")
			pinned := createZoneCommand(ctx, t, repo, tenant, nil, &paused, "nuclei")
			assertPollParity(ctx, t, repo, tenant, paused, nil, 2)

			pauseSensorSQL(ctx, t, sqlDB, paused, end)

			assertPollParity(ctx, t, repo, tenant, paused, nil, 0)
			got, err := repo.ClaimManyForSensor(ctx, tenant, paused, nil, []shared.ID{pool, pinned})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 0 {
				t.Fatalf("a paused sensor claimed %v, want nothing", got)
			}
			ok, err := repo.ClaimForSensor(ctx, tenant, pinned, paused.String())
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				t.Fatal("a paused sensor claimed its pinned command by id")
			}
			assertPollParity(ctx, t, repo, tenant, other, nil, 1)

			// The end time passes: work again, with no periodic job run.
			pauseSensorSQL(ctx, t, sqlDB, paused, "NOW() - interval '1 second'")
			ok, err = repo.ClaimForSensor(ctx, tenant, pinned, paused.String())
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatal("after the end time the sensor could not claim its command")
			}
		})
	}
}

func TestSharedClaim_PausedSensorGetsNoNewWork(t *testing.T) {
	db := openPlatformJobDB(t)
	ctx := context.Background()
	repo := NewCommandRepository(&DB{DB: db})
	tool := uniqueTool()
	tenant := seedTestTenant(ctx, t, db)

	job := seedSharedJob(ctx, t, db, tenant, sharedJobSeed{tool: tool, platform: true})
	s := seedSharedSensor(ctx, t, db, sharedSensorSeed{tools: []string{tool}})

	pauseSensorSQL(ctx, t, db, s, "NULL")
	if got := offered(ctx, t, repo, s, nil, job); len(got) != 0 {
		t.Fatalf("a paused shared sensor was offered %v, want nothing", got)
	}
	pauseSensorSQL(ctx, t, db, s, "NOW() - interval '1 second'")
	if got := offered(ctx, t, repo, s, nil, job); len(got) != 1 {
		t.Fatalf("after the end time: offered %v, want the shared job", got)
	}
}

func TestSensorSelection_LeavesOutPaused(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewSensorRepository(&DB{DB: sqlDB})
	zones := NewScanZoneRepository(&DB{DB: sqlDB})
	tenant := seedTestTenant(ctx, t, sqlDB)
	tool := uniqueTool()
	paused := seedZoneSensor(ctx, t, sqlDB, &tenant, "paused", zoneSensorOpts{tools: []string{tool}})
	zone := newTestZone(t, tenant, "DC", false, "10.40.0.0/16")
	if err := zones.Create(ctx, zone); err != nil {
		t.Fatal(err)
	}
	if err := zones.AssignSensor(ctx, tenant, zone.ID, paused, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := zones.RoutableSensors(ctx, tenant, []shared.ID{zone.ID}, tool); err != nil || len(got[zone.ID]) != 1 {
		t.Fatalf("before the pause: routable %v, err %v, want the sensor", got, err)
	}
	pauseSensorSQL(ctx, t, sqlDB, paused, "NULL")

	withCapacity, err := repo.FindAvailableWithCapacity(ctx, tenant, nil, tool)
	if err != nil {
		t.Fatal(err)
	}
	if len(withCapacity) != 0 {
		t.Errorf("FindAvailableWithCapacity returned a paused sensor")
	}
	for _, name := range []string{tool, ""} {
		got, err := repo.FindAvailableWithTool(ctx, tenant, name)
		if err != nil {
			t.Fatal(err)
		}
		if got != nil {
			t.Errorf("FindAvailableWithTool(%q) returned a paused sensor", name)
		}
	}
	// A job still waits for the organization's own sensor: it is not
	// treated as a tool the organization has no sensor for.
	own, err := repo.FindByCapabilities(ctx, tenant, nil, tool)
	if err != nil {
		t.Fatal(err)
	}
	if len(own) != 1 {
		t.Errorf("FindByCapabilities: %d sensors, want the paused one kept", len(own))
	}
	routable, err := zones.RoutableSensors(ctx, tenant, []shared.ID{zone.ID}, tool)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(routable[zone.ID]); n != 0 {
		t.Errorf("RoutableSensors returned %d sensors, want the paused one left out", n)
	}
}
