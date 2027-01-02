package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Who got a notice is stored for that organization only, goes with the next
// notice and with the hold, and is not written once the hold has ended.
func TestScanApprovalHold_WhoWasTold_DB(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	org, other, ended := seedScanTriggerTenant(ctx, t, db), seedScanTriggerTenant(ctx, t, db), seedScanTriggerTenant(ctx, t, db)
	repo := NewScanPolicyRepository(&DB{DB: db})
	if _, err := db.ExecContext(ctx, `UPDATE tenants SET scan_approval_held_until = now() + interval '14 days' WHERE id IN ($1, $2)`,
		org.String(), other.String()); err != nil {
		t.Fatal(err)
	}
	hold := func(id shared.ID) *scanpolicy.Hold {
		t.Helper()
		all, err := repo.ListHolds(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range all {
			if h.TenantID == id {
				return &h
			}
		}
		return nil
	}
	save := func(id shared.ID, n int, told []string) {
		t.Helper()
		if err := repo.SaveHoldNotices(ctx, id, n, told); err != nil {
			t.Fatal(err)
		}
	}
	if h := hold(org); h == nil || h.Notices != 0 || len(h.Told) != 0 {
		t.Fatalf("a new hold: %+v", h)
	}
	told := []string{"1:app:" + shared.NewID().String(), "1:mail:" + shared.NewID().String()}
	save(org, 0, told)
	if h := hold(org); h.Notices != 0 || !slices.Equal(h.Told, told) {
		t.Fatalf("stored %+v, want %v", h, told)
	}
	if h := hold(other); len(h.Told) != 0 {
		t.Fatalf("another organization: %+v", h)
	}
	save(org, 1, nil)
	if h := hold(org); h.Notices != 1 || len(h.Told) != 0 {
		t.Fatalf("after the first notice: %+v", h)
	}

	save(org, 1, told)
	save(ended, 1, told)
	if err := repo.ClearHold(ctx, org); err != nil {
		t.Fatal(err)
	}
	for _, id := range []shared.ID{org, ended} {
		var notices, left int
		if err := db.QueryRowContext(ctx, `SELECT scan_approval_hold_notices, cardinality(scan_approval_hold_told) FROM tenants WHERE id = $1`,
			id.String()).Scan(&notices, &left); err != nil {
			t.Fatal(err)
		}
		if notices != 0 || left != 0 || hold(id) != nil {
			t.Fatalf("without a hold: %d notices, %d records", notices, left)
		}
	}
}
