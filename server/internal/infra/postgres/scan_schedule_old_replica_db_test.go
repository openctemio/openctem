package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
)

// During an upgrade an old replica moves next_run_at itself (a plain
// compare-and-set, as before the claim) beside a new replica that claims the
// same occurrence. Whatever the order, the unique key lets one run start
// (plain inserts, so the key is the only guard).
func TestScheduleClaim_OldReplicaMovingNextRunBesideAClaimStartsOneRun(t *testing.T) {
	for _, claimFirst := range []bool{true, false} {
		ctx := context.Background()
		db := openScanDB(t)
		repo := NewScanRepository(&DB{DB: db})
		runs := NewScanRunRepository(&DB{DB: db})
		tenantID := seedScanTriggerTenant(ctx, t, db)
		due := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
		scanID := seedDueScan(t, db, tenantID, due)

		oldMove := func() int64 {
			res, err := db.ExecContext(ctx, `UPDATE scans SET next_run_at = $3 WHERE id = $1 AND tenant_id = $2 AND next_run_at = $4`,
				scanID.String(), tenantID.String(), due.Add(24*time.Hour), due)
			if err != nil {
				t.Fatal(err)
			}
			n, _ := res.RowsAffected()
			return n
		}
		if claimFirst {
			if claimTenant(ctx, t, repo, tenantID, time.Now()) == nil {
				t.Fatal("the new replica did not claim the occurrence")
			}
			oldMove()
		} else {
			if oldMove() != 1 {
				t.Fatal("the old replica's move did not apply")
			}
			claimTenant(ctx, t, repo, tenantID, time.Now())
		}

		first := runs.Create(ctx, newOccurrenceRun(t, tenantID, scanID, &due))
		second := runs.Create(ctx, newOccurrenceRun(t, tenantID, scanID, &due))
		if first != nil || !errors.Is(second, scanrun.ErrOccurrenceAlreadyRun) {
			t.Fatalf("claimFirst=%v: starts = %v, %v; want one run and ErrOccurrenceAlreadyRun", claimFirst, first, second)
		}
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM scan_runs WHERE scan_id = $1 AND scheduled_for = $2`, scanID.String(), due).Scan(&n); err != nil || n != 1 {
			t.Fatalf("claimFirst=%v: %d runs for the occurrence (err %v), want 1", claimFirst, n, err)
		}
	}
}
