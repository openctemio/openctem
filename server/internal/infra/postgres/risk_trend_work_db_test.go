package postgres

import (
	"context"
	"testing"
)

// A day whose work was never counted says so (null), a recounted day says when,
// and storing the work apart is not a step in the open count.
func TestTrend_OldDayUnknownIsNull(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	add := func(of string, daysAgo, open, rule int, work, recounted any) {
		mustExec(t, db, `INSERT INTO risk_snapshots (tenant_id, snapshot_date, findings_open, open_rule, findings_open_work, work_recounted_at)
			VALUES ($1, (now() AT TIME ZONE 'UTC')::date - $2::int, $3, $4, $5, $6)`, of, daysAgo, open, rule, work, recounted)
	}
	add(tenant.String(), 3, 10, 2, nil, nil)
	add(tenant.String(), 2, 11, 2, 4, "2026-03-05T10:00:00Z")
	add(tenant.String(), 1, 12, 3, 5, nil)
	add(other.String(), 1, 99, 3, 99, nil)

	points, err := NewDashboardRepository(db).GetRiskTrend(ctx, tenant, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 3 {
		t.Fatalf("points = %d, want 3", len(points))
	}
	old, recounted, counted := points[0], points[1], points[2]
	if old.FindingsOpen != 10 || old.FindingsOpenWork != nil || old.Recounted {
		t.Errorf("old day: %+v, want the stored count and no work", old)
	}
	if recounted.FindingsOpenWork == nil || *recounted.FindingsOpenWork != 4 || !recounted.Recounted || recounted.RecountedOn != "2026-03-05" {
		t.Errorf("recounted day: %+v", recounted)
	}
	if counted.FindingsOpenWork == nil || *counted.FindingsOpenWork != 5 || counted.Recounted || counted.OpenRuleChanged {
		t.Errorf("new day: %+v", counted)
	}
}
