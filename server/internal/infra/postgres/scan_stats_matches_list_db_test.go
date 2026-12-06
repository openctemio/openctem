package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The scans page headline counts (GET /scans/stats) count exactly the rows
// the default scans list shows: an archived scan, saved or one-off, and an
// unsaved quick scan are in neither, and another tenant's scans never count.
func TestScanStats_MatchDefaultList(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewScanRepository(&DB{DB: db})
	tenantID := seedScanTriggerTenant(ctx, t, db)
	other := seedScanTriggerTenant(ctx, t, db)

	seedOneOff(ctx, t, db, tenantID, "saved one", false, time.Hour)
	seedOneOff(ctx, t, db, tenantID, "saved two", false, time.Hour)
	seedOneOff(ctx, t, db, tenantID, "unsaved quick scan", true, time.Hour)
	archivedSaved := seedOneOff(ctx, t, db, tenantID, "archived saved", false, time.Hour)
	archivedOneOff := seedOneOff(ctx, t, db, tenantID, "archived one-off", true, time.Hour)
	for _, id := range []any{archivedSaved.String(), archivedOneOff.String()} {
		if _, err := db.ExecContext(ctx, `UPDATE scans SET archived_at = NOW(), status = 'disabled' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	// Another tenant's saved scan.
	seedOneOff(ctx, t, db, other, "other tenant saved", false, time.Hour)

	list, err := repo.ListWhere(ctx, mustCompileScanList(t, tenantID), pagination.New(1, 100))
	if err != nil {
		t.Fatalf("ListWhere: %v", err)
	}
	stats, err := repo.GetStats(ctx, tenantID)
	if err != nil {
		t.Fatalf("GetStats: %v", err)
	}
	if list.Total != 2 {
		t.Fatalf("default list total = %d, want the 2 saved, unarchived scans", list.Total)
	}
	if stats.Total != list.Total {
		t.Fatalf("stats total = %d, list total = %d: the counts must use the list's filter", stats.Total, list.Total)
	}
	if got := stats.Active + stats.Paused + stats.Disabled; got != stats.Total {
		t.Fatalf("status counts sum to %d, total %d", got, stats.Total)
	}
	if stats.Disabled != 0 {
		t.Fatalf("disabled = %d, want 0 (the archived scans are disabled and must not count)", stats.Disabled)
	}
	var byType int64
	for _, n := range stats.ByScanType {
		byType += n
	}
	var bySchedule int64
	for _, n := range stats.ByScheduleType {
		bySchedule += n
	}
	if byType != list.Total || bySchedule != list.Total {
		t.Fatalf("by scan type %d, by schedule %d, want %d each", byType, bySchedule, list.Total)
	}

	otherStats, err := repo.GetStats(ctx, other)
	if err != nil {
		t.Fatalf("GetStats other: %v", err)
	}
	if otherStats.Total != 1 {
		t.Fatalf("other tenant total = %d, want only its own scan", otherStats.Total)
	}
}

func mustCompileScanList(t *testing.T, tenantID shared.ID) *filterspec.Where {
	t.Helper()
	w, err := scan.CompileList(tenantID, &filterspec.Spec{}, false)
	if err != nil {
		t.Fatalf("compile list: %v", err)
	}
	return w
}
