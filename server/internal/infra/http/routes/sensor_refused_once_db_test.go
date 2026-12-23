package routes

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/app/sensor"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The change to refused, and back, is recorded once each, not at every
// heartbeat that says the same.
func TestRefusedSensor_IsRecordedOncePerChange(t *testing.T) {
	h := newV3Harness(t)
	s := h.newKeyBound(h.newTenant())
	id, err := shared.IDFromString(s.id)
	if err != nil {
		t.Fatal(err)
	}
	beat := func(reason string, times int) {
		t.Helper()
		for range times {
			if err := h.sensors.UpdateHeartbeat(t.Context(), id, sensor.SensorHeartbeatData{Protocol: 2, Binding: "v2", FallbackReason: reason}); err != nil {
				t.Fatal(err)
			}
		}
	}
	count := func(typ sensordom.EventType) (n int) {
		t.Helper()
		if err := h.db.QueryRowContext(t.Context(), `SELECT COALESCE(SUM(repeat_count), 0) FROM sensor_events WHERE sensor_id = $1 AND type = $2`, s.id, string(typ)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beat("", 3)
	online := count(sensordom.EventOnline)
	if n := count(sensordom.EventWorkRefused); n != 0 || online != 1 {
		t.Fatalf("before: %d refused, %d online events; want 0, 1", n, online)
	}
	beat(sensordom.FallbackIdentityRefused, 4)
	if n := count(sensordom.EventWorkRefused); n != 1 || count(sensordom.EventOnline) != online {
		t.Fatalf("after four refused heartbeats: %d refused, %d online events; want 1, %d", n, count(sensordom.EventOnline), online)
	}
	beat("shared_sensor", 4)
	if n := count(sensordom.EventOnline); n != online+1 || count(sensordom.EventWorkRefused) != 1 {
		t.Fatalf("after four good heartbeats: %d online, %d refused events; want %d, 1", n, count(sensordom.EventWorkRefused), online+1)
	}
}
