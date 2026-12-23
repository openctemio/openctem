package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
)

// An administrator's edit that read the sensor before its last heartbeat or
// the health ladder changed it must not write the old health and time back.
// Disabling and revoking still take the sensor offline.
func TestSensorUpdate_LeavesHealthAndLastSeenAlone(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := &SensorRepository{db: &DB{DB: db}}
	tenantID := seedTestTenant(ctx, t, db)

	for _, c := range []struct {
		name    string
		now     string // the stored health when the edit is saved
		edit    func(*sensor.Sensor)
		want    string
		updated func(*sensor.Sensor) bool
	}{
		{"rename, offline since", "offline", func(a *sensor.Sensor) { a.Name = "renamed-1" }, "offline",
			func(a *sensor.Sensor) bool { return a.Name == "renamed-1" }},
		{"rename, in error since", "error", func(a *sensor.Sensor) { a.Name = "renamed-2" }, "error",
			func(a *sensor.Sensor) bool { return a.Name == "renamed-2" }},
		{"activate, late since", "late", func(a *sensor.Sensor) { a.Activate() }, "late",
			func(a *sensor.Sensor) bool { return a.Status == sensor.SensorStatusActive }},
		{"disable", "online", func(a *sensor.Sensor) { a.Disable("maintenance") }, "offline",
			func(a *sensor.Sensor) bool { return a.Status == sensor.SensorStatusDisabled }},
		{"revoke", "online", func(a *sensor.Sensor) { a.Revoke("lost host") }, "offline",
			func(a *sensor.Sensor) bool { return a.Status == sensor.SensorStatusRevoked }},
	} {
		t.Run(c.name, func(t *testing.T) {
			id := seedSensor(ctx, t, db, tenantID, "online", nil, "nuclei", 0)
			edited, err := repo.GetByID(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			seen := time.Now().Add(-time.Second).UTC().Truncate(time.Millisecond)
			if _, err := db.ExecContext(ctx, `UPDATE sensors SET health = $2, last_seen_at = $3 WHERE id = $1`, id.String(), c.now, seen); err != nil {
				t.Fatal(err)
			}
			c.edit(edited)
			if err := repo.Update(ctx, edited); err != nil {
				t.Fatal(err)
			}
			got, err := repo.GetByID(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if string(got.Health) != c.want {
				t.Errorf("health %s, want %s", got.Health, c.want)
			}
			if got.LastSeenAt == nil || !got.LastSeenAt.Equal(seen) {
				t.Errorf("last seen %v, want %v", got.LastSeenAt, seen)
			}
			if !c.updated(got) {
				t.Errorf("the edit is not stored: %+v", got)
			}
		})
	}
}
