package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A task's members are read by task id, active and left ones together (a
// canceled task keeps the findings it held). The partial index over active
// members cannot serve that, and without another one every recompute and every
// list page reads the whole member table.
func TestRemediationMemberCounts_ReadsByTask(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	// Sequential scans off: the plan shows which index can serve the lookup.
	if _, err := tx.ExecContext(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	// The member side of memberCountsSQL alone: with the findings join the
	// planner's choice of outer side depends on statistics.
	rows, err := tx.QueryContext(ctx, `EXPLAIN SELECT tm.finding_id FROM remediation_task_members tm
		WHERE tm.tenant_id = $1 AND tm.task_id = ANY($2::uuid[])
		  AND (tm.left_at IS NULL OR `+canceledHeldSQL("tm")+`)`, //nolint:gosec // constant condition
		shared.NewID().String(), pq.Array([]string{shared.NewID().String()}))
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "idx_remediation_task_members_by_task") {
		t.Fatalf("members are not read by their task:\n%s", plan.String())
	}
}
