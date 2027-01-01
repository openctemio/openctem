package controller

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// A stored day keeps the work beside the open count it always had, per
// organization.
func TestSnapshot_StoresWork(t *testing.T) {
	f := newInformationalFixture(t)
	const day = "2001-07-07"
	c := NewRiskSnapshotController(f.db, logger.NewNop())
	c.now = func() time.Time { return time.Date(2001, 7, 7, 12, 0, 0, 0, time.UTC) }
	for range 2 { // a second run of the day updates the same row
		if _, err := c.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		tenant           string
		open, work, rule int
	}{
		{f.tenant.String(), 6, 3, 3},
		{f.other.String(), 2, 1, 3},
	} {
		var open, work, rule int
		if err := f.db.QueryRowContext(context.Background(), `SELECT findings_open, findings_open_work, open_rule
			FROM risk_snapshots WHERE tenant_id = $1 AND snapshot_date = $2::date`, tc.tenant, day).Scan(&open, &work, &rule); err != nil {
			t.Fatal(err)
		}
		if open != tc.open || work != tc.work || rule != tc.rule {
			t.Errorf("open %d work %d rule %d, want %d, %d, %d", open, work, rule, tc.open, tc.work, tc.rule)
		}
	}
}
