package postgres

import (
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The lane and run counts are computed once per poll, not once per pending
// row (command_claim_lanes.go). Two guards: the order is the one the
// per-row form gives, and the plan keeps both counts as materialized CTEs.

// orderedPoll runs the poll's query and returns the ids it offers in order.
func (f *fairFixture) orderedPoll(query string, args []any) []shared.ID {
	f.t.Helper()
	rows, err := f.db.QueryContext(f.ctx, "SELECT id FROM ("+query+") q", args...)
	if err != nil {
		f.t.Fatalf("poll query: %v", err)
	}
	defer rows.Close()
	var ids []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			f.t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return ids
}

// A mixed fast and slow queue across runs, with finished and held work on
// the sensor, is offered in the same order whether the counts are
// materialized or inlined into the per-row plan.
func TestFairPoll_MaterializedCountsKeepOrder(t *testing.T) {
	f := newFairFixture(t)
	f.reportSpeeds(0)
	runs := []string{shared.NewID().String(), shared.NewID().String(), shared.NewID().String(), ""}
	for i := 0; i < 12; i++ {
		tool, n := "nuclei", 1+i%7 // 2 min and up: some short, some long
		if i%3 == 0 {
			tool, n = "dnsx", 1+i
		}
		f.addTool(runs[i%len(runs)], tool, n, time.Duration(60+i*45)*time.Second)
	}
	f.hold(f.addTool(runs[0], "nuclei", 1, time.Hour), 20*time.Minute, 0)
	f.hold(f.addTool(runs[1], "dnsx", 2, time.Hour), 40*time.Minute, 10*time.Minute)
	f.hold(f.addTool(runs[1], "nuclei", 3, time.Hour), 50*time.Minute, 5*time.Minute)

	where, args := pendingForSensorWhere(f.tenant, &f.sensor, nil)
	query := fairPendingQuery(f.cmds.selectQuery(), where, true, 20)
	if !strings.Contains(query, "AS MATERIALIZED") {
		t.Fatal("the poll query has no materialized count")
	}
	inlined := strings.ReplaceAll(query, "AS MATERIALIZED", "AS NOT MATERIALIZED")
	got, want := f.orderedPoll(query, args), f.orderedPoll(inlined, args)
	if len(got) < 12 {
		t.Fatalf("poll offered %d commands, want the 12 pending ones and more", len(got))
	}
	if len(got) != len(want) {
		t.Fatalf("materialized poll offered %d commands, inlined %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("order differs at %d: materialized %v, inlined %v", i, got, want)
		}
	}
	if repo := f.poll(20); len(repo) != len(got) {
		t.Fatalf("repository poll offered %d, query %d", len(repo), len(got))
	}
}

// The plan computes the sensor's lane use and the runs' held counts once:
// both are CTEs of their own, not folded into the per-row join.
func TestFairPoll_PlanComputesCountsOnce(t *testing.T) {
	f := newFairFixture(t)
	f.reportSpeeds(0)
	for i := 0; i < 30; i++ {
		f.addTool(shared.NewID().String(), "nuclei", 1+i%4, time.Duration(i+1)*time.Minute)
	}
	if _, err := f.db.ExecContext(f.ctx, `ANALYZE commands`); err != nil {
		t.Fatal(err)
	}
	where, args := pendingForSensorWhere(f.tenant, &f.sensor, nil)
	rows, err := f.db.QueryContext(f.ctx, "EXPLAIN "+fairPendingQuery(f.cmds.selectQuery(), where, true, 10), args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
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
	for _, cte := range []string{"CTE lane_busy", "CTE run_held"} {
		if !strings.Contains(plan.String(), cte) {
			t.Errorf("plan has no %q: it is computed per row again\n%s", cte, plan.String())
		}
	}
}

// Another organization's activity on its own sensor never changes this
// organization's order or counts, however busy it was.
func TestFairPoll_MaterializedCountsAreTenantScoped(t *testing.T) {
	f := newFairFixture(t)
	f.reportSpeeds(0)
	other := seedTestTenant(f.ctx, t, f.db)
	otherSensor := seedZoneSensor(f.ctx, t, f.db, &other, "other-mat", zoneSensorOpts{tools: []string{"nuclei", "dnsx"}})
	run := shared.NewID().String()
	for range 4 {
		raw := []byte(`{"scanner":"nuclei","targets":["x.example.test"],"scan_run_id":"` + run + `"}`)
		cmd, err := command.NewCommand(other, command.CommandTypeScan, command.CommandPriorityNormal, raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.cmds.Create(f.ctx, cmd); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.ExecContext(f.ctx, `UPDATE commands SET status = 'running', sensor_id = $1,
			acknowledged_at = NOW() - INTERVAL '30 minutes' WHERE id = $2`, otherSensor.String(), cmd.ID.String()); err != nil {
			t.Fatal(err)
		}
	}
	a := f.addTool(run, "nuclei", 1, 3*time.Minute)
	b := f.addTool(run, "nuclei", 1, 2*time.Minute)
	if got := f.poll(10); len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("order = %v, want [%v %v]: the other organization's held jobs of the same run id must not count", got, a, b)
	}
}
