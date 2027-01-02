package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A removed (revoked) sensor is in no list and no total unless asked for.
func TestRemovedSensor_InNoListOrTotalUnlessAsked(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewSensorRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	kept := seedZoneSensor(ctx, t, db, &tenant, "kept", zoneSensorOpts{})
	gone := seedZoneSensor(ctx, t, db, &tenant, "gone", zoneSensorOpts{})
	if _, err := db.ExecContext(ctx, `UPDATE sensors SET status = 'revoked' WHERE id = $1`, gone.String()); err != nil {
		t.Fatal(err)
	}

	list := func(f sensor.Filter) []shared.ID {
		t.Helper()
		f.TenantID = &tenant
		res, err := repo.List(ctx, f, pagination.New(1, 50))
		if err != nil {
			t.Fatal(err)
		}
		if int(res.Total) != len(res.Data) {
			t.Errorf("total %d for %d rows", res.Total, len(res.Data))
		}
		ids := make([]shared.ID, 0, len(res.Data))
		for _, a := range res.Data {
			ids = append(ids, a.ID)
		}
		return ids
	}
	if got := list(sensor.Filter{LeaveOutRemoved: true}); len(got) != 1 || got[0] != kept {
		t.Errorf("default list = %v, want only the sensor that is kept", got)
	}
	revoked := sensor.SensorStatusRevoked
	if got := list(sensor.Filter{Status: &revoked}); len(got) != 1 || got[0] != gone {
		t.Errorf("removed list = %v, want only the removed sensor", got)
	}

	if n, err := repo.CountByTenant(ctx, tenant); err != nil || n != 1 {
		t.Errorf("count = %d, %v, want 1", n, err)
	}
	stats, err := repo.GetTenantSensorStats(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Total != 1 {
		t.Errorf("total = %d, want 1", stats.Total)
	}
	// The filter still says how many there are to look at.
	if stats.ByStatus["revoked"] != 1 || stats.ByStatus["active"] != 1 {
		t.Errorf("by status = %v", stats.ByStatus)
	}
	var health, kinds, modes int
	for _, n := range stats.ByHealth {
		health += n
	}
	for _, n := range stats.ByType {
		kinds += n
	}
	for _, n := range stats.ByMode {
		modes += n
	}
	if health != 1 || kinds != 1 || modes != 1 {
		t.Errorf("health %d, type %d, mode %d, want 1 each", health, kinds, modes)
	}
}
