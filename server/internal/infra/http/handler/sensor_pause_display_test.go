package handler

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func onlineDaemon(now time.Time) *sensor.Sensor {
	tenant := shared.NewID()
	seen := now.Add(-5 * time.Second)
	return &sensor.Sensor{ID: shared.NewID(), TenantID: &tenant, Status: sensor.SensorStatusActive,
		Health: sensor.SensorHealthOnline, ExecutionMode: sensor.ExecutionModeDaemon, LastSeenAt: &seen,
		CreatedAt: now.Add(-48 * time.Hour), MaxConcurrentJobs: 4}
}

// A paused sensor is "paused" with no other reason, whether it is online or
// not, and a removed one stays removed.
func TestSensorResponse_PausedSensorIsPaused(t *testing.T) {
	now := time.Now()
	p := sensor.DefaultHealthPolicy()
	at, until := now.Add(-time.Minute), now.Add(time.Hour)

	a := onlineDaemon(now)
	a.PausedAt, a.PausedUntil = &at, &until
	got := sensorResponseAt(a, p, now)
	if got.DisplayState != "paused" || got.TopReason != "" {
		t.Errorf("online and paused: display_state %q, top_reason %q", got.DisplayState, got.TopReason)
	}
	if got.PausedUntil == nil {
		t.Error("the end of the pause is missing")
	}

	a.Health = sensor.SensorHealthOffline
	seen := now.Add(-48 * time.Hour)
	a.LastSeenAt = &seen
	if got = sensorResponseAt(a, p, now); got.DisplayState != "paused" {
		t.Errorf("silent and paused: display_state %q", got.DisplayState)
	}

	a.Status = sensor.SensorStatusRevoked
	if got = sensorResponseAt(a, p, now); got.DisplayState != "removed" {
		t.Errorf("removed while paused: display_state %q", got.DisplayState)
	}

	b := onlineDaemon(now)
	over := now.Add(-time.Second)
	b.PausedAt, b.PausedUntil = &at, &over
	never := sensorResponseAt(onlineDaemon(now), p, now)
	if got = sensorResponseAt(b, p, now); got.DisplayState != never.DisplayState {
		t.Errorf("after the end of the pause: display_state %q", got.DisplayState)
	}
}

// The fleet summary offers no paused sensor for work, and a removed sensor is
// in no version or SDK count.
func TestFleetSummary_PausedAndRemoved(t *testing.T) {
	now := time.Now()
	h := &SensorHandler{now: time.Now}
	working := onlineDaemon(now)
	paused := onlineDaemon(now)
	at := now.Add(-time.Minute)
	paused.PausedAt = &at
	gone := onlineDaemon(now)
	gone.Status = sensor.SensorStatusRevoked

	var resp SensorStatsResponse
	h.addFleetSummary(&resp, []*sensor.Sensor{working, paused, gone}, sensor.DefaultHealthPolicy())
	if resp.CanTakeJobs != 1 || resp.JobSlots != 4 {
		t.Errorf("can_take_jobs %d, job_slots %d; want 1 and 4", resp.CanTakeJobs, resp.JobSlots)
	}
	want := 0
	if len(working.AssessHealth(now, sensor.DefaultHealthPolicy()).Reasons) > 0 {
		want = 1
	}
	if resp.NeedsAttention != want {
		t.Errorf("needs_attention %d, want %d: a paused sensor is paused, not in need of attention", resp.NeedsAttention, want)
	}
	sum := func(m map[string]int) (n int) {
		for _, v := range m {
			n += v
		}
		return n
	}
	if sum(resp.BySDKVersion) != 2 || sum(resp.BySDKStatus) != 2 || sum(resp.ByVersionStatus) != 2 {
		t.Errorf("by_sdk_version %v, by_sdk_status %v, by_version_status %v; a removed sensor is counted",
			resp.BySDKVersion, resp.BySDKStatus, resp.ByVersionStatus)
	}
}
