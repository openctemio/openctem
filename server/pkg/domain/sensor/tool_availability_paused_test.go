package sensor

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A paused sensor keeps its tools listed and is counted as paused, not as one
// that takes work.
func TestComputeToolAvailability_Paused(t *testing.T) {
	now := time.Now()
	seen, since := now.Add(-time.Second), now.Add(-time.Hour)
	a := &Sensor{ID: shared.NewID(), Name: "s", Status: SensorStatusActive, Health: SensorHealthOnline, LastSeenAt: &seen,
		PausedAt: &since}
	a.Reported.Tools = []ReportedTool{{Name: "nuclei", Installed: true}}
	got := ComputeToolAvailability([]CatalogTool{{Name: "nuclei", Enabled: true}}, []SensorInventory{{Sensor: a}}, nil, now)
	if len(got) != 1 || got[0].Status != ToolOfflineOnly || got[0].SensorsTotal != 1 || got[0].SensorsPaused != 1 {
		t.Fatalf("availability = %+v", got)
	}
}
