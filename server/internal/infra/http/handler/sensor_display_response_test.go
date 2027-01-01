package handler

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Every sensor the API answers says what the console shows for it: one of the
// display states and at most one reason.
func TestSensorResponse_DisplayStateAndTopReason(t *testing.T) {
	now := time.Now()
	tenant := shared.NewID()
	seen := now.Add(-48 * time.Hour)
	a := &sensor.Sensor{ID: shared.NewID(), TenantID: &tenant, Status: sensor.SensorStatusActive,
		Health: sensor.SensorHealthOffline, LastSeenAt: &seen, InlineKeyExpiresAt: &seen}
	got := sensorResponseAt(a, sensor.DefaultHealthPolicy(), now)
	if got.DisplayState != "offline" || got.TopReason != "key_expired" {
		t.Fatalf("display_state %q, top_reason %q; want offline, key_expired", got.DisplayState, got.TopReason)
	}
	a.Status = sensor.SensorStatusDisabled
	got = sensorResponseAt(a, sensor.DefaultHealthPolicy(), now)
	if got.DisplayState != "paused" || got.TopReason != "" {
		t.Fatalf("display_state %q, top_reason %q; want paused and no reason", got.DisplayState, got.TopReason)
	}
}
