package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
)

// A skipped occurrence is stored on the scan (and read back by the scan
// queries), only in the scan's own tenant; a later start clears it.
func TestScheduleMisfire_RecordReadClear_TenantScoped(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewScanRepository(&DB{DB: db})
	tenantID := seedScanTriggerTenant(ctx, t, db)
	otherTenant := seedScanTriggerTenant(ctx, t, db)

	missed := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Microsecond)
	scanID := seedDueScan(t, db, tenantID, missed)
	next := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	c := claimTenant(ctx, t, repo, tenantID, time.Now())
	if c == nil {
		t.Fatal("not claimed")
	}
	// The note and the move of the schedule are one write.
	if ok, err := repo.MissOccurrence(ctx, *c, &next, scan.MissReasonPlatformUnavailable); err != nil || !ok {
		t.Fatalf("miss: %v %v", ok, err)
	}
	got, err := repo.GetByTenantAndID(ctx, tenantID, scanID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastMissedAt == nil || !got.LastMissedAt.Equal(missed) || got.LastMissedReason != scan.MissReasonPlatformUnavailable ||
		got.NextRunAt == nil || !got.NextRunAt.Equal(next) {
		t.Fatalf("misfire not stored: %v %q next %v", got.LastMissedAt, got.LastMissedReason, got.NextRunAt)
	}

	// Another tenant cannot clear it.
	if err := repo.ClearScheduleMisfire(ctx, otherTenant, scanID); err != nil {
		t.Fatal(err)
	}
	if got, _ = repo.GetByTenantAndID(ctx, tenantID, scanID); got.LastMissedAt == nil {
		t.Fatal("another tenant cleared the misfire")
	}
	if err := repo.ClearScheduleMisfire(ctx, tenantID, scanID); err != nil {
		t.Fatal(err)
	}
	if got, _ = repo.GetByTenantAndID(ctx, tenantID, scanID); got.LastMissedAt != nil || got.LastMissedReason != "" {
		t.Fatal("misfire not cleared")
	}
}
