package postgres

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// seedLaneQueue fills the fixture organization with n pending scans spread
// over 20 runs (mixed tools and target counts, host keys), 2,000 scans the
// sensor finished in the last hour and 6 it still holds: the shape of a busy
// organization's claim.
func seedLaneQueue(t *testing.T, f *fairFixture, n int) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO commands (tenant_id, type, priority, payload, status, created_at, host_keys)
		SELECT $1, 'scan', 'normal',
		       jsonb_build_object('scanner', CASE WHEN g % 3 = 0 THEN 'dnsx' ELSE 'nuclei' END,
		                          'scan_run_id', ('00000000-0000-4000-8000-' || lpad((g % 20)::text, 12, '0')),
		                          'targets', (SELECT jsonb_agg('h' || g || '-' || k || '.example.test') FROM generate_series(1, 1 + g % 25) k)),
		       'pending', NOW() - make_interval(secs => g), ARRAY['h' || g || '.example.test']
		FROM generate_series(1, $2::int) g`, f.tenant.String(), n); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO commands (tenant_id, sensor_id, type, payload, status, created_at, acknowledged_at, completed_at)
		SELECT $1, $2, 'scan', jsonb_build_object('scanner', CASE WHEN g % 2 = 0 THEN 'dnsx' ELSE 'nuclei' END, 'targets', jsonb_build_array('x.example.test')),
		       'completed', NOW() - INTERVAL '2 hours', NOW() - make_interval(secs => 3000 - g), NOW() - make_interval(secs => 2990 - g)
		FROM generate_series(1, 2000) g`, f.tenant.String(), f.sensor.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(ctx, `
		INSERT INTO commands (tenant_id, sensor_id, type, payload, status, created_at, acknowledged_at)
		SELECT $1, $2, 'scan', jsonb_build_object('scanner', 'nuclei', 'targets', jsonb_build_array('y.example.test'),
		       'scan_run_id', ('00000000-0000-4000-8000-' || lpad((g % 20)::text, 12, '0'))),
		       'running', NOW() - INTERVAL '2 hours', NOW() - make_interval(secs => 100 * g)
		FROM generate_series(1, 6) g`, f.tenant.String(), f.sensor.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(ctx, `ANALYZE commands`); err != nil {
		t.Fatal(err)
	}
}

// TestFairPollScale prints the organization poll's EXPLAIN (ANALYZE,
// BUFFERS) at each size in LANE_POLL_BENCH (a comma list of pending
// commands). It is a measurement, skipped unless the variable is set.
func TestFairPollScale(t *testing.T) {
	sizes := os.Getenv("LANE_POLL_BENCH")
	if sizes == "" {
		t.Skip("set LANE_POLL_BENCH=1000,10000,100000 to measure the organization poll")
	}
	for _, s := range strings.Split(sizes, ",") {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(s, func(t *testing.T) {
			db := testdb.PrivateDatabase(t, "lane_poll_scale", "../../../migrations")
			f := &fairFixture{db: db, ctx: context.Background(), cmds: NewCommandRepository(&DB{DB: db}), t: t}
			f.tenant = seedTestTenant(f.ctx, t, db)
			f.sensor = seedZoneSensor(f.ctx, t, db, &f.tenant, "scale", zoneSensorOpts{tools: []string{"nuclei", "dnsx"}})
			f.reportSpeeds(0)
			seedLaneQueue(t, f, n)

			where, args := pendingForSensorWhere(f.tenant, &f.sensor, nil)
			query := fairPendingQuery(f.cmds.selectQuery(), where, true, 10)
			var best time.Duration
			for i := 0; i < 5; i++ {
				start := time.Now()
				if _, err := f.cmds.GetPendingForSensor(f.ctx, f.tenant, &f.sensor, nil, 10); err != nil {
					t.Fatal(err)
				}
				d := time.Since(start)
				if i == 0 || d < best {
					best = d
				}
				if d > 20*time.Second {
					break // a slow poll: one sample is enough
				}
			}
			rows, err := db.QueryContext(f.ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query, args...)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var plan strings.Builder
			for rows.Next() {
				var line string
				_ = rows.Scan(&line)
				plan.WriteString(line + "\n")
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			fmt.Printf("=== pending=%d best of 5 = %v\n%s\n", n, best, plan.String())
		})
	}
}
