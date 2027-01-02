package routes

// What happens to a job a shared sensor is running when the instance
// administrator pauses that sensor. The platform console words its pause
// text after this (admin.sharedFleet.pauseDesc and fleetDesc). Requires
// DATABASE_URL.

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

func TestSharedSensorPause_RunningJobFinishes(t *testing.T) {
	limits := testSharedLimits{}
	h := sharedHarness(t, limits)
	limits[h.tenantID] = -1
	ctx := context.Background()
	db := &postgres.DB{DB: h.db}
	fleet := postgres.NewSharedFleetRepository(db)
	tool := uniqueTool()
	a := h.newSharedSensor("shared-paused")
	h.isolate(a, tool)
	job := h.sharedJob(h.tenantID, a.id, 3)
	base := "/api/v2/sensor/commands/" + job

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

	// The pause itself: the one write the console's pause action makes.
	if err := fleet.PauseSharedSensorForPlatform(ctx, shared.MustIDFromString(a.id), "maintenance", "paused"); err != nil {
		t.Fatal(err)
	}

	// Its heartbeat keeps the lease of the job it is running.
	if _, err := h.db.ExecContext(ctx, `UPDATE commands SET lease_expires_at = now() + interval '20 seconds' WHERE id = $1`, job); err != nil {
		t.Fatal(err)
	}
	before := leaseEnd()
	resp, raw := h.call(a.key, http.MethodPost, "/api/v2/sensor/heartbeat",
		map[string]any{"status": "running", "running": []string{job}})
	h.want(resp, raw, http.StatusOK, "")
	if renewed := leaseEnd().Sub(before); renewed <= 0 {
		t.Fatalf("a paused sensor's lease was not renewed: %s", raw)
	}

	// It gets no new job.
	waiting := h.pendingSharedJob(h.tenantID, tool)
	if got := idsOf(h.sharedClaim(a.key)); len(got) != 0 {
		t.Fatalf("a paused sensor claimed %v", got)
	}

	// The results and the completion of the job it was running are accepted.
	rid := newReportID()
	resp, raw = h.putBound(a.key, job, rid, 3, v2Segment("semgrep", "2.0", "pause-after-"+shared.NewID().String()))
	h.want(resp, raw, http.StatusAccepted, "")
	if tenant, n := h.reportTenant(a.id, rid); n == 0 || tenant != h.tenantID {
		t.Fatalf("the report of a paused sensor: %d stored for %q", n, tenant)
	}
	resp, raw = h.call(a.key, http.MethodPost, base+"/complete", map[string]any{"result": map[string]any{"tool": "semgrep", "findings": 0}}, protov2.HeaderLeaseEpoch, "3")
	h.want(resp, raw, http.StatusOK, "")

	// Resumed, it takes the waiting job.
	if err := fleet.ResumeSharedSensorForPlatform(ctx, shared.MustIDFromString(a.id)); err != nil {
		t.Fatal(err)
	}
	if got := idsOf(h.sharedClaim(a.key)); len(got) != 1 || got[waiting].ID != waiting {
		t.Fatalf("a resumed sensor claimed %v, want %s", got, waiting)
	}
}
