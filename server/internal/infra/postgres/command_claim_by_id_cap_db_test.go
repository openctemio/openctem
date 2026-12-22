package postgres

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A claim by id takes a scan only into a free slot of the sensor: a sensor
// that fires claims for every queued id, one by one or in parallel, holds no
// more scans than its job limit, and a sensor of another organization claims
// none of them.
func TestClaimForSensor_CapsScansAtFreeSlots(t *testing.T) {
	f := newBalanceFixture(t)
	s := f.sensor("hoarder", 2, zoneSensorOpts{tools: []string{"nuclei"}})
	ids := f.jobs(8, "nuclei", 0)

	var won atomic.Int32
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := f.cmds.ClaimForSensor(f.ctx, f.tenant, id, s.String())
			if err != nil {
				t.Errorf("claim %s: %v", id, err)
			}
			if ok {
				won.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := won.Load(); got != 2 {
		t.Fatalf("claimed %d scans by id with a job limit of 2", got)
	}
	held, err := f.cmds.CountHeldScans(f.ctx, f.tenant, s)
	if err != nil || held != 2 {
		t.Fatalf("held %d (%v), want 2", held, err)
	}

	// A finished scan frees its slot for the next claim.
	f.exec(`UPDATE commands SET status = 'completed', completed_at = NOW()
		WHERE id = (SELECT id FROM commands WHERE tenant_id = $1 AND sensor_id = $2 AND status = 'acknowledged' LIMIT 1)`,
		f.tenant.String(), s.String())
	claimed := 0
	for _, id := range ids {
		if ok, err := f.cmds.ClaimForSensor(f.ctx, f.tenant, id, s.String()); err != nil {
			t.Fatal(err)
		} else if ok {
			claimed++
		}
	}
	if claimed != 1 {
		t.Fatalf("claimed %d after one slot freed, want 1", claimed)
	}

	// Cross-tenant: another organization's sensor, under this tenant's id or
	// its own, claims nothing.
	other := newBalanceFixture(t)
	stranger := other.sensor("other-org", 10, zoneSensorOpts{tools: []string{"nuclei"}})
	for _, id := range ids {
		for _, tid := range []shared.ID{f.tenant, other.tenant} {
			if ok, err := f.cmds.ClaimForSensor(f.ctx, tid, id, stranger.String()); err != nil || ok {
				t.Fatalf("tenant %s: another organization's sensor claimed %s (ok=%t, err=%v)", tid, id, ok, err)
			}
		}
	}
}
