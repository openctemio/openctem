package postgres

import (
	"context"
	"testing"
	"time"
)

// A scheduled run stopped by a scan window moves next_run_at to the opening:
// compare-and-set from the claimed occurrence, only in the scan's tenant. An
// edit made while the run was being started wins.
func TestScheduledRunDeferral(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewScanRepository(&DB{DB: db})
	tenantID := seedScanTriggerTenant(ctx, t, db)
	otherTenant := seedScanTriggerTenant(ctx, t, db)
	scanID := seedDueScan(t, db, tenantID, time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond))
	until := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Microsecond)

	c := claimTenant(ctx, t, repo, tenantID, time.Now())
	if c == nil {
		t.Fatal("not claimed")
	}
	foreign := *c
	foreign.TenantID = otherTenant
	if ok, err := repo.SkipOccurrence(ctx, foreign, &until); err != nil || ok {
		t.Fatalf("another tenant deferred the scan: ok=%v err=%v", ok, err)
	}
	if ok, err := repo.SkipOccurrence(ctx, *c, &until); err != nil || !ok {
		t.Fatalf("defer: ok=%v err=%v", ok, err)
	}
	if got := nextRunOf(t, db, scanID); got == nil || !got.Equal(until) {
		t.Fatalf("next_run_at = %v, want %v", got, until)
	}

	// The opening is claimed, and the scan is rescheduled meanwhile.
	if c = claimTenant(ctx, t, repo, tenantID, until); c == nil {
		t.Fatal("the opening is not claimable")
	}
	edited := until.Add(24 * time.Hour)
	mustExec(t, db, `UPDATE scans SET next_run_at = $2 WHERE id = $1`, scanID.String(), edited)
	later := until.Add(time.Hour)
	if ok, err := repo.SkipOccurrence(ctx, *c, &later); err != nil || ok {
		t.Fatalf("deferred over an edit: ok=%v err=%v", ok, err)
	}
	if got := nextRunOf(t, db, scanID); got == nil || !got.Equal(edited) {
		t.Fatalf("next_run_at = %v, want the edited %v", got, edited)
	}
}
