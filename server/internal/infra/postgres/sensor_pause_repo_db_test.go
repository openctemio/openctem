package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func pausedRow(ctx context.Context, t *testing.T, db *sql.DB, id shared.ID) (at, until sql.NullTime, reason sql.NullString) {
	t.Helper()
	if err := db.QueryRowContext(ctx, `SELECT paused_at, paused_until, pause_reason FROM sensors WHERE id = $1`,
		id.String()).Scan(&at, &until, &reason); err != nil {
		t.Fatalf("read pause: %v", err)
	}
	return at, until, reason
}

func TestPauseSensor_OwnActiveSensorsOnly(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewSensorRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	mine := seedZoneSensor(ctx, t, db, &tenant, "mine", zoneSensorOpts{})
	shrd := seedSharedSensor(ctx, t, db, sharedSensorSeed{})
	revoked := seedZoneSensor(ctx, t, db, &tenant, "gone", zoneSensorOpts{})
	disabled := seedZoneSensor(ctx, t, db, &tenant, "off", zoneSensorOpts{})
	setStatus := func(id shared.ID, status string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `UPDATE sensors SET status = $2 WHERE id = $1`, id.String(), status); err != nil {
			t.Fatal(err)
		}
	}
	setStatus(revoked, "revoked")
	setStatus(disabled, "disabled")

	for name, c := range map[string]struct{ tenant, id shared.ID }{
		"another organization's sensor": {other, mine},
		"a shared sensor":               {tenant, shrd},
		"a revoked sensor":              {tenant, revoked},
		"a disabled sensor":             {tenant, disabled},
	} {
		if err := repo.PauseSensor(ctx, c.tenant, c.id, sensor.PauseRequest{}); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("pausing %s: %v, want not found", name, err)
		}
		if at, _, _ := pausedRow(ctx, t, db, c.id); at.Valid {
			t.Errorf("%s was paused", name)
		}
	}

	if err := repo.PauseSensor(ctx, tenant, mine, sensor.PauseRequest{}); err != nil {
		t.Fatal(err)
	}
	if resumed, err := repo.ResumeSensor(ctx, other, mine); err != nil || resumed {
		t.Errorf("another organization resumed it: %v, %v", resumed, err)
	}
	if at, _, _ := pausedRow(ctx, t, db, mine); !at.Valid {
		t.Fatal("the sensor is not paused")
	}
	if resumed, err := repo.ResumeSensor(ctx, tenant, mine); err != nil || !resumed {
		t.Fatalf("resume: %v, %v", resumed, err)
	}
	if resumed, err := repo.ResumeSensor(ctx, tenant, mine); err != nil || resumed {
		t.Errorf("resuming again: %v, %v, want nothing to do", resumed, err)
	}
}

// Two people pausing at once: the later pause sets the end and the reason,
// and the sensor has been paused since the first one.
func TestPauseSensor_AgainReplacesEndAndReason(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewSensorRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	id := seedZoneSensor(ctx, t, db, &tenant, "s", zoneSensorOpts{})

	until := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	if err := repo.PauseSensor(ctx, tenant, id, sensor.PauseRequest{Until: &until, Reason: "first"}); err != nil {
		t.Fatal(err)
	}
	first, _, _ := pausedRow(ctx, t, db, id)
	if err := repo.PauseSensor(ctx, tenant, id, sensor.PauseRequest{Reason: "second"}); err != nil {
		t.Fatal(err)
	}
	at, end, reason := pausedRow(ctx, t, db, id)
	if !at.Time.Equal(first.Time) {
		t.Errorf("paused_at moved from %v to %v", first.Time, at.Time)
	}
	if end.Valid || reason.String != "second" {
		t.Errorf("end %v reason %q, want no end and the second reason", end, reason.String)
	}

	got, err := repo.GetByTenantAndID(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsPaused(time.Now()) || got.PauseReason != "second" || got.CanTakeJobs(time.Now()) {
		t.Errorf("read back: paused %v reason %q takes jobs %v", got.IsPaused(time.Now()), got.PauseReason, got.CanTakeJobs(time.Now()))
	}
}

func TestPauseSensor_StaysWhenThePersonIsDeleted(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	repo := NewSensorRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	id := seedZoneSensor(ctx, t, sqlDB, &tenant, "s", zoneSensorOpts{})
	user := seedUser(ctx, t, db)
	if _, err := sqlDB.ExecContext(ctx, `UPDATE users SET name = 'Pausing Person' WHERE id = $1`, user.String()); err != nil {
		t.Fatalf("name the person: %v", err)
	}

	if err := repo.PauseSensor(ctx, tenant, id, sensor.PauseRequest{By: &user}); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetByTenantAndID(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.PausedBy == nil || *got.PausedBy != user || got.PausedByName == "" {
		t.Fatalf("paused by %v %q, want the person", got.PausedBy, got.PausedByName)
	}
	if _, err := sqlDB.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, user.String()); err != nil {
		t.Fatalf("remove the person: %v", err)
	}
	got, err = repo.GetByTenantAndID(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsPaused(time.Now()) || got.PausedBy != nil || got.PausedByName != "" {
		t.Errorf("paused %v by %v %q, want still paused with no name", got.IsPaused(time.Now()), got.PausedBy, got.PausedByName)
	}
}

// Disabling and revoking are stops of their own: they clear the pause, so a
// sensor activated again is not silently still paused. Editing a paused
// sensor keeps it paused, even from a copy read before the pause.
func TestPauseSensor_UpdateAndThePause(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewSensorRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)

	for _, status := range []sensor.SensorStatus{sensor.SensorStatusDisabled, sensor.SensorStatusRevoked} {
		id := seedZoneSensor(ctx, t, db, &tenant, "s-"+string(status), zoneSensorOpts{})
		stale, err := repo.GetByTenantAndID(ctx, tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.PauseSensor(ctx, tenant, id, sensor.PauseRequest{Reason: "r"}); err != nil {
			t.Fatal(err)
		}
		stale.Description = "edited"
		if err := repo.Update(ctx, stale); err != nil {
			t.Fatal(err)
		}
		if at, _, _ := pausedRow(ctx, t, db, id); !at.Valid {
			t.Fatalf("editing the sensor ended its pause")
		}
		stale.Status = status
		if err := repo.Update(ctx, stale); err != nil {
			t.Fatal(err)
		}
		if at, _, reason := pausedRow(ctx, t, db, id); at.Valid || reason.Valid {
			t.Errorf("%s: the pause is still there", status)
		}
	}
}

func TestExpirePauses_ClearsOnlyThoseThatRanOut(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewSensorRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	over := seedZoneSensor(ctx, t, db, &tenant, "over", zoneSensorOpts{})
	later := seedZoneSensor(ctx, t, db, &tenant, "later", zoneSensorOpts{})
	open := seedZoneSensor(ctx, t, db, &tenant, "open", zoneSensorOpts{})
	pauseSensorSQL(ctx, t, db, over, "NOW() - interval '1 minute'")
	pauseSensorSQL(ctx, t, db, later, "NOW() + interval '1 hour'")
	pauseSensorSQL(ctx, t, db, open, "NULL")

	expired, err := repo.ExpirePausesForPlatform(ctx, 10000)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, e := range expired {
		switch e.SensorID {
		case over:
			found++
			if e.TenantID == nil || *e.TenantID != tenant || e.Name == "" || e.Until.IsZero() {
				t.Errorf("expired pause %+v lacks its organization, name or end", e)
			}
		case later, open:
			t.Errorf("a pause that is not over was cleared")
		}
	}
	if found != 1 {
		t.Fatalf("the pause that ran out was reported %d times, want once", found)
	}
	if at, _, _ := pausedRow(ctx, t, db, over); at.Valid {
		t.Error("the pause that ran out is still there")
	}
}
