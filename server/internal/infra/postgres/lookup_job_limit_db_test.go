package postgres

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/contract/ctlookup"
	"github.com/openctemio/contract/dnsposture"

	"github.com/openctemio/openctem/server/pkg/domain/lookupjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The limit of jobs in flight is counted in the database, so it holds for all
// replicas together; an expired or answered job frees its place.
func TestLookupJobRepository_CreateBelow_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	r := NewLookupJobRepository(&DB{DB: db})
	tenants := []shared.ID{seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)}
	now := time.Now().UTC()
	if _, err := db.ExecContext(ctx, `DELETE FROM sensor_lookup_jobs WHERE capability = $1`, dnsposture.Capability); err != nil {
		t.Fatal(err)
	}
	job := func(i int, capability string, expires time.Time) *lookupjob.Job {
		return &lookupjob.Job{ID: shared.NewID(), TenantID: tenants[i%2], Capability: capability, Tool: lookupjob.Tools[capability],
			Target: "example.com", Input: json.RawMessage(`{}`), Status: lookupjob.StatusOpen, CreatedAt: now, ExpiresAt: expires}
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		created []*lookupjob.Job
	)
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j := job(i, dnsposture.Capability, now.Add(time.Minute))
			ok, err := r.CreateBelow(ctx, j, 2)
			if err != nil {
				t.Error(err)
			}
			if ok {
				mu.Lock()
				created = append(created, j)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(created) != 2 {
		t.Fatalf("%d jobs created at once, want 2", len(created))
	}
	// Another capability has its own places.
	if ok, err := r.CreateBelow(ctx, job(0, ctlookup.Capability, now.Add(time.Minute)), 2); err != nil || !ok {
		t.Fatalf("a certificate lookup waited for DNS jobs: %v %v", ok, err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE sensor_lookup_jobs SET expires_at = $2 WHERE id = $1`, created[0].ID.String(), now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if ok, err := r.CreateBelow(ctx, job(0, dnsposture.Capability, now.Add(time.Minute)), 2); err != nil || !ok {
		t.Fatalf("an expired job keeps its place: %v %v", ok, err)
	}
	if ok, err := r.CreateBelow(ctx, job(1, dnsposture.Capability, now.Add(time.Minute)), 2); err != nil || ok {
		t.Fatalf("a third job: %v %v", ok, err)
	}
	if err := r.Delete(ctx, created[1].TenantID, created[1].ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := r.CreateBelow(ctx, job(1, dnsposture.Capability, now.Add(time.Minute)), 2); err != nil || !ok {
		t.Fatalf("after an answer: %v %v", ok, err)
	}
}
