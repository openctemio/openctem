package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// One scan whose stored step settings this release cannot read used to stop
// ListDueForExecution, so no scheduled scan of any tenant ran. Now the
// other tenant's due scan is listed, and the unreadable one is taken out of
// the schedule with a reason instead of running with guessed settings. The
// tenant's own scan list still shows it.
func TestListDueForExecution_UnreadableScanIsParked(t *testing.T) {
	ctx := context.Background()
	db := openScanRecDB(t)
	repo := NewScanRepository(&DB{DB: db})
	broken := seedScanRecTenant(ctx, t, db)
	healthy := seedScanRecTenant(ctx, t, db)

	due := func(tenant shared.ID, name string) *scan.Scan {
		t.Helper()
		sc, err := scan.NewScanWithTargets(tenant, name, []string{"example.com"}, scan.ScanTypeSingle)
		if err != nil {
			t.Fatal(err)
		}
		sc.ScannerName = "nuclei"
		if err := repo.Create(ctx, sc); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM scans WHERE id = $1`, sc.ID.String()) })
		mustExec(t, db, `UPDATE scans SET status = 'active', schedule_type = 'daily',
			next_run_at = NOW() - interval '1 minute' WHERE id = $1`, sc.ID.String())
		return sc
	}
	bad := due(broken, "unreadable settings")
	good := due(healthy, "fine")
	// A value whose shape the reader cannot decode (an array where an object
	// of parameters belongs).
	mustExec(t, db, `UPDATE scans SET step_params = '{"*:vuln.templates": [1, 2]}' WHERE id = $1`, bad.ID.String())

	got, err := repo.ListDueForExecution(ctx, time.Now())
	if err != nil {
		t.Fatalf("one unreadable scan stopped the scheduler: %v", err)
	}
	var sawGood, sawBad bool
	for _, s := range got {
		sawGood = sawGood || s.ID == good.ID
		sawBad = sawBad || s.ID == bad.ID
	}
	if !sawGood || sawBad {
		t.Fatalf("due list: good %v, unreadable %v", sawGood, sawBad)
	}

	var next *time.Time
	var reason string
	if err := db.QueryRowContext(ctx, `SELECT next_run_at, COALESCE(last_missed_reason, '') FROM scans WHERE id = $1`,
		bad.ID.String()).Scan(&next, &reason); err != nil {
		t.Fatal(err)
	}
	if next != nil || reason != scan.MissReasonSettingsUnreadable {
		t.Fatalf("unreadable scan: next_run_at %v reason %q", next, reason)
	}
	// The healthy tenant's scan was not touched.
	if err := db.QueryRowContext(ctx, `SELECT next_run_at FROM scans WHERE id = $1`, good.ID.String()).Scan(&next); err != nil || next == nil {
		t.Fatalf("healthy scan lost its next run: %v %v", next, err)
	}

	// The tenant's list and the scan itself open (settings empty, flagged)
	// instead of a 500, so it can be saved again; the flag makes a trigger
	// refuse it.
	tid := broken
	res, err := repo.List(ctx, scan.Filter{TenantID: &tid}, pagination.New(1, 50))
	if err != nil || len(res.Data) != 1 || res.Data[0].ID != bad.ID || res.Data[0].SettingsUnreadable != "step_params" {
		t.Fatalf("tenant list: %v %d", err, len(res.Data))
	}
	one, err := repo.GetByTenantAndID(ctx, broken, bad.ID)
	if err != nil || one.SettingsUnreadable != "step_params" || len(one.StepParams) != 0 {
		t.Fatalf("get: %v", err)
	}
	// Another tenant cannot read it.
	if _, err := repo.GetByTenantAndID(ctx, healthy, bad.ID); err == nil {
		t.Fatal("another tenant read the scan")
	}
}
