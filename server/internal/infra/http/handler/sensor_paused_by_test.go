package handler

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Who paused is read by everyone who may read the sensor, so an account whose
// name is its e-mail address is shown by the part before the @.
func TestSensorResponse_PausedByNameHidesAddress(t *testing.T) {
	now := time.Now()
	for stored, want := range map[string]string{
		"jane.doe@example.com": "jane.doe",
		"Jane Doe":             "Jane Doe",
		"":                     "",
	} {
		tenant := shared.NewID()
		a := &sensor.Sensor{TenantID: &tenant, PausedAt: &now, PausedByName: stored}
		if got := sensorResponseAt(a, sensor.HealthPolicy{}, now).PausedByName; got != want {
			t.Errorf("stored %q: paused_by_name %q, want %q", stored, got, want)
		}
	}
}
