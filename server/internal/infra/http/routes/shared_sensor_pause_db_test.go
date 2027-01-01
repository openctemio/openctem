package routes

// What happens to a job a shared sensor is running when the instance
// administrator pauses that sensor. The platform console words its pause
// text after this (admin.sharedFleet.pauseDesc and fleetDesc). Requires
// DATABASE_URL.

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestSharedSensorPause_RunningJobResultsAreRefused(t *testing.T) {
	h := newCtlHarness(t)
	ctx := context.Background()
	db := &postgres.DB{DB: h.db}
	a := h.newSharedSensor("shared-paused")
	job := h.sharedJob(h.tenantID, a.id, 3)
	base := "/api/v2/sensor/commands/" + job

	// Before the pause the sensor's results are accepted.
	resp, raw := h.putBound(a.key, job, newReportID(), 3, v2Segment("semgrep", "2.0", "pause-before"))
	h.want(resp, raw, http.StatusAccepted, "")

	// The harness wires no lease renewal; the server does.
	h.sensors.SetLeaseRenewer(postgres.NewCommandRepository(db))
	leaseEnd := func() time.Time {
		t.Helper()
		var end time.Time
		if err := h.db.QueryRowContext(ctx, `SELECT lease_expires_at FROM commands WHERE id = $1`, job).Scan(&end); err != nil {
			t.Fatal(err)
		}
		return end
	}
	// heartbeat lists the job as running, its lease about to end, and
	// returns how much later the lease ends afterwards.
	heartbeat := func() (string, time.Duration) {
		t.Helper()
		if _, err := h.db.ExecContext(ctx, `UPDATE commands SET lease_expires_at = now() + interval '20 seconds' WHERE id = $1`, job); err != nil {
			t.Fatal(err)
		}
		before := leaseEnd()
		resp, raw := h.call(a.key, http.MethodPost, "/api/v2/sensor/heartbeat",
			map[string]any{"status": "running", "running": []string{job}})
		h.want(resp, raw, http.StatusOK, "")
		return string(raw), leaseEnd().Sub(before)
	}
	if body, renewed := heartbeat(); renewed <= 0 {
		t.Fatalf("control: an active sensor's heartbeat did not renew the lease: %s", body)
	}

	// The pause itself: the one write the console's pause action makes.
	if err := postgres.NewSharedFleetRepository(db).SetSharedSensorStatusForPlatform(ctx,
		shared.MustIDFromString(a.id), string(sensordom.SensorStatusDisabled), "maintenance"); err != nil {
		t.Fatal(err)
	}

	// Its heartbeat still answers, says pause, and renews nothing.
	body, renewed := heartbeat()
	if !strings.Contains(body, `"status":"paused"`) {
		t.Fatalf("heartbeat does not say paused: %s", body)
	}
	if renewed != 0 {
		t.Fatalf("a paused sensor's lease was renewed by %s", renewed)
	}

	// The results and the completion of the job it was running are refused.
	rule := "pause-after-" + shared.NewID().String()
	rid := newReportID()
	resp, raw = h.putBound(a.key, job, rid, 3, v2Segment("semgrep", "2.0", rule))
	h.want(resp, raw, http.StatusUnauthorized, ingestProblem("unauthenticated"))
	if _, n := h.reportTenant(a.id, rid); n != 0 {
		t.Fatal("a paused sensor's report was stored")
	}
	resp, raw = h.call(a.key, http.MethodPost, base+"/complete", []byte(`{"result":{"tool":"semgrep","findings":0}}`))
	h.want(resp, raw, http.StatusUnauthorized, ingestProblem("unauthenticated"))

	// When the lease ends the job goes back to the queue.
	if _, err := h.db.ExecContext(ctx, `UPDATE commands SET lease_expires_at = now() - interval '1 second' WHERE id = $1`, job); err != nil {
		t.Fatal(err)
	}
	if _, err := postgres.NewCommandRepository(db).RequeueExpiredLeases(ctx); err != nil {
		t.Fatal(err)
	}
	var status, holder string
	if err := h.db.QueryRowContext(ctx, `SELECT status, COALESCE(sensor_id::text, '') FROM commands WHERE id = $1`, job).Scan(&status, &holder); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || holder != "" {
		t.Fatalf("after the lease ended: status %q holder %q, want a queued job with no holder", status, holder)
	}
}
