package postgres

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The lane and run counts are computed once per poll, not once per pending
// row (command_claim_lanes.go), and the bounded read
// (command_bounded_claim.go) offers what ranking the whole queue would.

// wholeQueueOrder is the dispatch order written the direct way: gate every
// pending command of the organization, rank them all, take the first limit.
func (f *fairFixture) wholeQueueOrder(limit int) []shared.ID {
	f.t.Helper()
	where, args := pendingForSensorWhere(f.tenant, &f.sensor, nil)
	rows, err := f.db.QueryContext(f.ctx, `
		WITH `+laneSensorCTE+`,
		`+laneBusyCTE+`,
		lane_pref AS (SELECT short_s <= long_s AS short_first FROM lane_busy),
		cand AS (
			SELECT commands.id AS c_id, commands.created_at AS c_at,
			       (CASE WHEN commands.priority <> 'critical' AND lane.short AND lane_pref.short_first THEN 2
			             ELSE `+claimClassSQL+` END) AS c_cls,
			       (lane.short IS DISTINCT FROM lane_pref.short_first) AS c_lane,
			       COALESCE(commands.payload->>'scan_run_id', commands.id::text) AS c_run
			FROM commands CROSS JOIN lane_sensor CROSS JOIN lane_pref
			CROSS JOIN LATERAL (SELECT `+shortJobSQL("commands")+` AS short) lane
			WHERE `+where+`
		)
		SELECT c_id::text FROM (
			SELECT cand.*, ROW_NUMBER() OVER (PARTITION BY c_cls, c_lane, c_run ORDER BY c_at, c_id)
			       + (SELECT count(*) FROM commands h WHERE h.tenant_id = $1 AND h.payload->>'scan_run_id' = c_run
			          AND h.status IN ('acknowledged', 'running')) AS c_rn
			FROM cand) r
		ORDER BY c_cls, c_lane, c_rn, c_at, c_id
		LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		f.t.Fatalf("whole queue order: %v", err)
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

// A mixed queue (runs and single jobs, fast and slow tools, job sizes,
// priorities, ages past the aging steps, pinned jobs, held work) is offered
// in exactly the order ranking the whole queue gives, at every page size.
func TestFairPoll_BoundedReadKeepsOrder(t *testing.T) {
	f := newFairFixture(t)
	f.reportSpeeds(0)
	runs := []string{shared.NewID().String(), shared.NewID().String(), shared.NewID().String(), ""}
	prios := []command.CommandPriority{command.CommandPriorityNormal, command.CommandPriorityLow,
		command.CommandPriorityHigh, command.CommandPriorityNormal, command.CommandPriorityCritical}
	for i := 0; i < 160; i++ {
		// At half a target per minute nuclei jobs of 1 or 2 targets are
		// short. Sizes 3 to 9 are left out: they are long but share a
		// stream size with the short ones, where the order is by age.
		tool, n := "nuclei", []int{1, 12, 40}[i%3]
		if i%4 == 0 {
			tool, n = "dnsx", 1+i%30
		}
		id := f.addTool(runs[(i*7)%len(runs)], tool, n, time.Duration(20+(i*977)%9000)*time.Second)
		pin := any(nil)
		if i%6 == 0 {
			pin = f.sensor.String()
		}
		if _, err := f.db.ExecContext(f.ctx, `UPDATE commands SET priority = $1, sensor_id = $2 WHERE id = $3`,
			string(prios[(i*3)%len(prios)]), pin, id.String()); err != nil {
			t.Fatal(err)
		}
	}
	f.hold(f.addTool(runs[0], "nuclei", 1, time.Hour), 20*time.Minute, 0)
	f.hold(f.addTool(runs[1], "dnsx", 2, time.Hour), 40*time.Minute, 10*time.Minute)
	f.hold(f.addTool(runs[1], "nuclei", 3, time.Hour), 50*time.Minute, 5*time.Minute)

	for _, limit := range []int{1, 3, 10, 40, 100} {
		got, want := f.poll(limit), f.wholeQueueOrder(limit)
		if len(got) != limit || len(want) != limit {
			t.Fatalf("limit %d: poll offered %d, whole queue %d", limit, len(got), len(want))
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("limit %d: order differs at %d: poll %v, whole queue %v", limit, i, got, want)
			}
		}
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
	query, args := fairPendingQuery(claimRead{where: where, args: args, withSensor: true}, 10)
	rows, err := f.db.QueryContext(f.ctx, "EXPLAIN "+query, args...)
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
	for _, part := range []string{"CTE lane_busy", "CTE run_held"} {
		if !strings.Contains(plan.String(), part) {
			t.Errorf("plan has no %q\n%s", part, plan.String())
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
	// b belongs to another run of this organization and is newer. Were the
	// other organization's four held jobs counted for a's run, that run would
	// look busy and b would go first.
	b := f.addTool(shared.NewID().String(), "nuclei", 1, 2*time.Minute)
	if got := f.poll(10); len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("order = %v, want [%v %v]: the other organization's held jobs of the same run id must not count", got, a, b)
	}
}
