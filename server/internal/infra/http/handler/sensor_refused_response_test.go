package handler

import (
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A client of an earlier release knows only the states it was built with: a
// refused sensor is answered with one of them, one that takes no jobs, and
// work_refused says the rest.
func TestSensorResponse_RefusedKeepsTheKnownStates(t *testing.T) {
	known := []string{"online", "degraded", "late", "stale", "offline", "idle", "never_connected", "disabled", "revoked"}
	now := time.Now()
	due, tenant := now.Add(30*time.Second), shared.NewID()
	a := &sensor.Sensor{ID: shared.NewID(), TenantID: &tenant, Status: sensor.SensorStatusActive, Health: sensor.SensorHealthError,
		LastSeenAt: &now, HeartbeatDueAt: &due, HeartbeatInterval: 30 * time.Second,
		Protocol: &sensor.ProtocolInfo{Version: 2, Binding: sensor.BindingV2, FallbackReason: sensor.FallbackIdentityRefused}}
	got := sensorResponseAt(a, sensor.DefaultHealthPolicy(), now)
	if !slices.Contains(known, got.State) || sensor.State(got.State).TakesJobs() || !got.WorkRefused {
		t.Fatalf("state %q, work_refused %t; want a known state that takes no jobs, true", got.State, got.WorkRefused)
	}
	counts := fleetStateCounts([]*sensor.Sensor{a}, sensor.DefaultHealthPolicy(), now)
	for st := range counts {
		if !slices.Contains(known, st) {
			t.Errorf("the fleet summary counts an unknown state %q", st)
		}
	}
	a.Protocol.FallbackReason, a.Health = "shared_sensor", sensor.SensorHealthOnline
	if sensorResponseAt(a, sensor.DefaultHealthPolicy(), now).WorkRefused {
		t.Error("a sensor on v2 by design is called refused")
	}
}
