package postgres

import (
	"os"
	"strings"
	"testing"
)

// A query that picks a sensor, or hands a job to one, must leave out paused
// sensors. This lists those queries by file; a new one belongs here.
func TestSensorPause_EveryDispatchPathFiltersPaused(t *testing.T) {
	paths := map[string]int{
		// poll and heartbeat doorbell (sensorWhere), claim by id
		"command_repository.go": 2,
		// shared poll and claim, and the shared re-queue candidates
		"command_shared_claim.go": 1,
		// peers a claim may leave work to
		"command_claim_balance.go": 1,
		// re-queue candidates after a refusal or a lost lease
		"command_refusal.go": 1,
		// lookup jobs: claim and "is there a sensor for this"
		"lookup_job_repository.go": 2,
		// feed relay rounds
		"feed_relay_round_repository.go": 1,
		// why a pending job waits
		"scan_run_stopped_claiming.go": 1,
		"scan_run_deadline_work.go":    1,
		// routing by zone, zone coverage and its paused count
		"scan_zone_repository.go": 3,
		// sensor selection, available tools and capabilities, and the read
		// that hides an ended pause
		"sensor_repository.go": 9,
	}
	for file, want := range paths {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		got := strings.Count(string(src), "sensorNotPausedSQL(") + strings.Count(string(src), "sensorNotPausedPredicate(")
		if got != want {
			t.Errorf("%s: %d paused-sensor conditions, want %d", file, got, want)
		}
	}
}
