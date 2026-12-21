package integration

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A group linked to a business unit counts its assets as unit members, so a
// change to that link re-scores them: adding or removing a member, linking or
// unlinking the group, deleting it, and a change to the unit's criticality.
// A group with no unit queues nothing.
func TestUnitMembersFromGroups_QueueTheMembers(t *testing.T) {
	db := setupTestDB(t)
	tenant := createTestTenant(t, db, "unit-groups")
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant.String())
		_ = db.Close()
	})

	asset := shared.NewID()
	mustExecPQ(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'ug-host', 'host')`, asset.String(), tenant.String())
	unit := shared.NewID()
	mustExecPQ(t, db, `INSERT INTO business_units (id, tenant_id, name, criticality) VALUES ($1, $2, 'Payments', 'high')`, unit.String(), tenant.String())
	plain := shared.NewID()
	mustExecPQ(t, db, `INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'ug-plain')`, plain.String(), tenant.String())
	linked := shared.NewID()
	mustExecPQ(t, db, `INSERT INTO asset_groups (id, tenant_id, name, business_unit_id) VALUES ($1, $2, 'ug-linked', $3)`, linked.String(), tenant.String(), unit.String())

	queued := func(table string) bool {
		var n int
		if err := db.QueryRowContext(context.Background(), `SELECT count(*) FROM `+table+` WHERE asset_id = $1 AND tenant_id = $2`,
			asset.String(), tenant.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	drain := func() {
		mustExecPQ(t, db, `DELETE FROM finding_priority_queue WHERE asset_id = $1`, asset.String())
		mustExecPQ(t, db, `DELETE FROM asset_risk_queue WHERE asset_id = $1`, asset.String())
	}
	expect := func(step string, want bool) {
		t.Helper()
		for _, table := range []string{"finding_priority_queue", "asset_risk_queue"} {
			if got := queued(table); got != want {
				t.Errorf("%s: %s queued = %v, want %v", step, table, got, want)
			}
		}
		drain()
	}
	drain()

	mustExecPQ(t, db, `INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, plain.String(), asset.String())
	expect("member of a group with no unit", false)

	mustExecPQ(t, db, `INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, linked.String(), asset.String())
	expect("member added to a linked group", true)

	var via string
	if err := db.QueryRowContext(context.Background(), `SELECT via FROM business_unit_members WHERE tenant_id = $1 AND asset_id = $2 AND business_unit_id = $3`,
		tenant.String(), asset.String(), unit.String()).Scan(&via); err != nil || via != "group" {
		t.Fatalf("business_unit_members: via %q, err %v; want group", via, err)
	}

	mustExecPQ(t, db, `UPDATE business_units SET criticality = 'critical' WHERE id = $1`, unit.String())
	expect("unit criticality changed", true)

	mustExecPQ(t, db, `UPDATE asset_groups SET business_unit_id = NULL WHERE id = $1`, linked.String())
	expect("group unlinked", true)

	mustExecPQ(t, db, `UPDATE asset_groups SET name = 'ug-linked-2' WHERE id = $1`, linked.String())
	expect("other group change", false)

	mustExecPQ(t, db, `UPDATE asset_groups SET business_unit_id = $2 WHERE id = $1`, linked.String(), unit.String())
	expect("group linked", true)

	mustExecPQ(t, db, `DELETE FROM asset_group_members WHERE asset_group_id = $1 AND asset_id = $2`, linked.String(), asset.String())
	expect("member removed", true)

	mustExecPQ(t, db, `INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, linked.String(), asset.String())
	drain()
	mustExecPQ(t, db, `DELETE FROM asset_groups WHERE id = $1`, linked.String())
	expect("linked group deleted", true)
}
