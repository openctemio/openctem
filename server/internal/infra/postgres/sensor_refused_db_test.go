package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
)

// A sensor whose identity protocol v3 refused only heartbeats: it takes no
// work while it says so, it is online again with the first heartbeat that no
// longer says so, and when it falls silent it goes offline without ever
// passing through late, a health that takes work.
func TestUpdateHeartbeat_RefusedSensorTakesNoWork(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	defer lockGlobalSweep(ctx, t, db)()
	repo := &SensorRepository{db: &DB{DB: db}}
	tenantID := seedTestTenant(ctx, t, db)
	id := seedSensor(ctx, t, db, tenantID, "online", nil, "nuclei", 0)

	beat := func(reason string) *sensor.Sensor {
		t.Helper()
		if ok, err := repo.UpdateHeartbeat(ctx, id, sensor.HeartbeatUpdate{TenantID: &tenantID, Interval: 30 * time.Second,
			Protocol: 2, Binding: sensor.BindingV2, FallbackReason: reason}); err != nil || !ok {
			t.Fatalf("heartbeat (%s): ok=%v err=%v", reason, ok, err)
		}
		a, err := repo.GetByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	takes := func() bool {
		t.Helper()
		got, err := repo.FindAvailableWithCapacity(ctx, tenantID, nil, "nuclei")
		if err != nil {
			t.Fatal(err)
		}
		one, err := repo.FindAvailableWithTool(ctx, tenantID, "nuclei")
		if err != nil {
			t.Fatal(err)
		}
		if (len(got) > 0) != (one != nil) {
			t.Fatalf("with capacity: %d, with tool: %v", len(got), one)
		}
		return one != nil
	}

	for _, step := range []struct {
		reason string
		state  sensor.State
		takes  bool
	}{
		{"platform_without_grpc", sensor.StateOnline, true},
		{sensor.FallbackIdentityRefused, sensor.StateRefused, false},
		{sensor.FallbackIdentityRefused, sensor.StateRefused, false},
		{"shared_sensor", sensor.StateOnline, true}, // on v2 by design: healthy
		{sensor.FallbackIdentityRefused, sensor.StateRefused, false},
		{"", sensor.StateOnline, true},
	} {
		a := beat(step.reason)
		st := a.AssessHealth(time.Now(), sensor.DefaultHealthPolicy()).State
		if st == sensor.StateDegraded {
			st = sensor.StateOnline
		}
		if st != step.state || a.CanTakeJobs(time.Now()) != step.takes || takes() != step.takes {
			t.Fatalf("%q: state %s (health %s), takes jobs %t, found for work %t; want %s, %t",
				step.reason, st, a.Health, a.CanTakeJobs(time.Now()), takes(), step.state, step.takes)
		}
	}

	// Silent while refused.
	beat(sensor.FallbackIdentityRefused)
	if _, err := db.ExecContext(ctx, `UPDATE sensors SET last_seen_at = NOW() - interval '1 hour', heartbeat_due_at = NOW() - interval '59 minutes' WHERE id = $1`, id.String()); err != nil {
		t.Fatal(err)
	}
	_, cands, err := repo.ListLivenessCandidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := findCandidate(cands, id)
	if !ok {
		t.Fatal("a refused sensor is not watched: it would never go offline")
	}
	if moved, err := repo.ApplyLiveness(ctx, sensor.SensorHealthLate, []sensor.LivenessCandidate{c}); err != nil || len(moved) != 0 {
		t.Fatalf("moved to late: %v, %v", moved, err)
	}
	if moved, err := repo.ApplyLiveness(ctx, sensor.SensorHealthOffline, []sensor.LivenessCandidate{c}); err != nil || len(moved) != 1 || sensorHealth(ctx, t, db, id) != "offline" {
		t.Fatalf("offline: %v, %v, health %s", moved, err, sensorHealth(ctx, t, db, id))
	}
	if a := beat(""); a.Health != sensor.SensorHealthOnline {
		t.Fatalf("back: health %s", a.Health)
	}
}
