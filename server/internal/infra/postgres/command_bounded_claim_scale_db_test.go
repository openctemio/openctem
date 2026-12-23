package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// seedClaimBacklog adds the pending scans from+1..to of tenant: 25 targets
// and 25 host keys each, spread over 20 runs and two tools. held: every one
// waits for a host the tenant's running job holds.
func seedClaimBacklog(ctx context.Context, t testing.TB, db *sql.DB, tenant shared.ID, from, to int, held bool) {
	t.Helper()
	busy := ""
	if held {
		busy = "busy.example.test"
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO commands (id, tenant_id, type, priority, payload, status, created_at, host_keys)
		SELECT gen_random_uuid(), $1, 'scan', 'normal',
		       jsonb_build_object('scanner', CASE WHEN g % 20 < 7 THEN 'dnsx' ELSE 'nuclei' END,
		                          'scan_run_id', '00000000-0000-4000-8000-' || lpad((g % 20)::text, 12, '0'),
		                          'targets', h.keys),
		       'pending', NOW() - make_interval(secs => g * 0.05),
		       h.keys || CASE WHEN $4 = '' THEN ARRAY[]::text[] ELSE ARRAY[$4] END
		FROM generate_series($2::int + 1, $3::int) g
		CROSS JOIN LATERAL (SELECT array_agg('h' || g || '-' || k || '.example.test') AS keys FROM generate_series(1, 25) k) h`,
		tenant.String(), from, to, busy); err != nil {
		t.Fatalf("seed backlog: %v", err)
	}
}

// seedClaimHistory gives tenant's sensor work it finished in the last hour,
// jobs it holds, and older finished commands of the organization.
func seedClaimHistory(ctx context.Context, t testing.TB, db *sql.DB, tenant, sensor shared.ID, finished int) {
	t.Helper()
	for _, q := range []string{`
		INSERT INTO commands (id, tenant_id, sensor_id, type, payload, status, created_at, acknowledged_at, completed_at)
		SELECT gen_random_uuid(), $1, $2, 'scan', jsonb_build_object('scanner', 'nuclei', 'targets', jsonb_build_array('x.example.test')),
		       'completed', NOW() - INTERVAL '2 days', NOW() - INTERVAL '2 days', NOW() - INTERVAL '2 days'
		FROM generate_series(1, $3::int)`, `
		INSERT INTO commands (id, tenant_id, sensor_id, type, payload, status, created_at, acknowledged_at, completed_at)
		SELECT gen_random_uuid(), $1, $2, 'scan', jsonb_build_object('scanner', CASE WHEN g % 2 = 0 THEN 'dnsx' ELSE 'nuclei' END, 'targets', jsonb_build_array('x.example.test')),
		       'completed', NOW() - INTERVAL '2 hours', NOW() - make_interval(secs => 3000 - g), NOW() - make_interval(secs => 2990 - g)
		FROM generate_series(1, least(150, $3::int)) g`, `
		INSERT INTO commands (id, tenant_id, sensor_id, type, payload, status, created_at, acknowledged_at, host_keys)
		SELECT gen_random_uuid(), $1, $2, 'scan', jsonb_build_object('scanner', 'nuclei', 'targets', jsonb_build_array('busy.example.test'),
		       'scan_run_id', '00000000-0000-4000-8000-' || lpad((g % 20)::text, 12, '0')),
		       'running', NOW() - INTERVAL '2 hours', NOW() - make_interval(secs => 100 * g),
		       ARRAY['r' || g || '.example.test', 'busy.example.test']
		FROM generate_series(1, least(6, $3::int)) g`} {
		if _, err := db.ExecContext(ctx, q, tenant.String(), sensor.String(), finished); err != nil {
			t.Fatalf("seed history: %v", err)
		}
	}
}

// TestBoundedClaimScale measures the organization claim, the shared claim and
// the doorbell at each number of pending commands in CLAIM_SCALE_BENCH (a
// rising comma list), with four other organizations as deep as the first. A
// measurement; without the variable it runs once at a small size. With auto_explain in the
// server's libraries, CLAIM_SCALE_EXPLAIN=1 also logs every plan to the server
// log.
func TestBoundedClaimScale(t *testing.T) {
	sizes := os.Getenv("CLAIM_SCALE_BENCH")
	if sizes == "" {
		sizes = "1000" // a small run that checks the measurement itself; the variable sets the real sizes
	}
	db := testdb.PrivateDatabase(t, "claim_scale", "../../../migrations")
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	repo := NewCommandRepository(&DB{DB: db})
	f := &fairFixture{db: db, ctx: ctx, cmds: repo, t: t}
	type org struct{ tenant, sensor shared.ID }
	var orgs, blocked []org
	newOrg := func(name string) org {
		o := org{tenant: seedTestTenant(ctx, t, db)}
		o.sensor = seedZoneSensor(ctx, t, db, &o.tenant, name, zoneSensorOpts{tools: []string{"nuclei", "dnsx"}})
		f.tenant, f.sensor = o.tenant, o.sensor
		f.reportSpeeds(0)
		seedClaimHistory(ctx, t, db, o.tenant, o.sensor, 10000)
		return o
	}
	for i := range 5 {
		orgs = append(orgs, newOrg(fmt.Sprintf("scale-%d", i)))
	}
	blocked = append(blocked, newOrg("scale-blocked"))
	tool := uniqueTool()
	sharedSensor := seedSharedSensor(ctx, t, db, sharedSensorSeed{tools: []string{tool}})
	sharedOrgs := seedTenants(ctx, t, db, 200)

	measure := func(name string, run func() (int, error)) {
		t.Helper()
		var took []time.Duration
		n := 0
		for range 6 {
			start := time.Now()
			got, err := run()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			n = got
			took = append(took, time.Since(start))
			if took[0] > 10*time.Second {
				break
			}
		}
		slices.Sort(took)
		fmt.Printf("%-22s median %-14v rows %d\n", name, took[len(took)/2].Round(10*time.Microsecond), n)
		if os.Getenv("CLAIM_SCALE_EXPLAIN") != "" {
			exec(`SET auto_explain.log_analyze = on`)
			exec(`SET auto_explain.log_buffers = on`)
			exec(`SET auto_explain.log_min_duration = 0`)
			exec(`SELECT 'MARK ` + name + `'`)
			if _, err := run(); err != nil {
				t.Fatal(err)
			}
			exec(`SET auto_explain.log_min_duration = -1`)
		}
	}
	prev := 0
	for _, s := range strings.Split(sizes, ",") {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		for _, o := range orgs {
			seedClaimBacklog(ctx, t, db, o.tenant, prev, n, false)
		}
		for _, o := range blocked {
			seedClaimBacklog(ctx, t, db, o.tenant, prev, n, true)
		}
		fmt.Printf("=== pending per organization = %d (insert of %d rows took %v)\n", n, 6*(n-prev), time.Since(start).Round(time.Millisecond))
		seedSharedJobs(ctx, t, db, sharedOrgs, (n-prev)/200, tool, "pending", nil)
		prev = n
		exec(`VACUUM ANALYZE commands`)
		o, b := orgs[0], blocked[0]
		f.tenant, f.sensor = o.tenant, o.sensor
		f.reportSpeeds(0)
		f.tenant, f.sensor = b.tenant, b.sensor
		f.reportSpeeds(0)
		measure("organization/"+s, func() (int, error) {
			c, err := repo.GetPendingForSensor(ctx, o.tenant, &o.sensor, nil, 10)
			return len(c), err
		})
		measure("all-hosts-busy/"+s, func() (int, error) {
			c, err := repo.GetPendingForSensor(ctx, b.tenant, &b.sensor, nil, 10)
			return len(c), err
		})
		measure("doorbell/"+s, func() (int, error) {
			w, err := repo.PendingWorkForSensor(ctx, o.tenant, o.sensor, nil, 100)
			return w.Count, err
		})
		measure("doorbell-busy/"+s, func() (int, error) {
			w, err := repo.PendingWorkForSensor(ctx, b.tenant, b.sensor, nil, 100)
			return w.Count, err
		})
		measure("split-candidates/"+s, func() (int, error) {
			c, err := repo.HostSplitCandidates(ctx, b.tenant, &b.sensor, nil, 10)
			return len(c), err
		})
		measure("shared/"+s, func() (int, error) {
			c, err := repo.GetSharedPendingForSensor(ctx, sharedSensor, nil, 10)
			return len(c), err
		})
	}
}

// TestBoundedClaimReach measures how many doorbell checks it takes, and how
// long they run, until a runnable command behind CLAIM_REACH_BENCH blocked
// ones is reported, with those spread over 1, 20 and 200 streams, for
// commands with 25 targets and for each reason they wait. A measurement;
// without the variable it runs once at a small size.
func TestBoundedClaimReach(t *testing.T) {
	depth, _ := strconv.Atoi(os.Getenv("CLAIM_REACH_BENCH"))
	if depth <= 0 {
		depth = 2000 // a small run that checks the measurement itself; the variable sets the real depth
	}
	db := testdb.PrivateDatabase(t, "claim_reach", "../../../migrations")
	ctx := context.Background()
	for _, why := range []string{"host held by a run", "host held by no run", "capability", "refused"} {
		for _, streams := range []int{1, 20, 200} {
			tenant := seedTestTenant(ctx, t, db)
			sensor := seedZoneSensor(ctx, t, db, &tenant, "reach", zoneSensorOpts{tools: []string{"nuclei"}})
			f := &fairFixture{db: db, ctx: ctx, cmds: NewCommandRepository(&DB{DB: db}), t: t, tenant: tenant, sensor: sensor}
			f.reportSpeeds(0)
			if _, err := db.ExecContext(ctx, `
				INSERT INTO commands (tenant_id, sensor_id, type, payload, status, acknowledged_at, host_keys)
				VALUES ($1, $2, 'scan', jsonb_build_object('scanner', 'nuclei') || CASE WHEN $3 THEN jsonb_build_object('scan_run_id', gen_random_uuid()) ELSE '{}' END,
				        'running', NOW(), ARRAY['held.example.test'])`, tenant.String(), sensor.String(), why == "host held by a run"); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, `
				INSERT INTO commands (tenant_id, type, priority, payload, status, created_at, host_keys, refused_by)
				SELECT $1, 'scan', 'normal', jsonb_build_object('scanner', 'nuclei', 'targets', h.keys,
				           'scan_run_id', '00000000-0000-4000-8000-' || lpad((g % $3)::text, 12, '0'))
				           || CASE WHEN $4 = 'capability' THEN '{"required_capabilities": ["absent"]}'::jsonb ELSE '{}' END,
				       'pending', NOW() - INTERVAL '2 hours' + make_interval(secs => g * 0.01),
				       h.keys || CASE WHEN $4 LIKE 'host%' THEN ARRAY['held.example.test'] ELSE '{}' END,
				       CASE WHEN $4 = 'refused' THEN ARRAY[$5::uuid] ELSE '{}' END
				FROM generate_series(1, $2::int) g
				CROSS JOIN LATERAL (SELECT array_agg('h' || g || '-' || k || '.example.test') AS keys FROM generate_series(1, 25) k) h`,
				tenant.String(), depth, streams, why, sensor.String()); err != nil {
				t.Fatal(err)
			}
			// As many targets as the others: the same stream.
			f.addTool(fmt.Sprintf("00000000-0000-4000-8000-%012d", streams-1), "nuclei", 25, 0)
			if _, err := db.ExecContext(ctx, `VACUUM ANALYZE commands`); err != nil {
				t.Fatal(err)
			}
			for _, single := range []bool{false, true} {
				f.cmds.sweeps = claimSweeps{}
				if single {
					f.cmds.sweeps.passes = 1
				}
				var worst time.Duration
				start, checks := time.Now(), 0
				for {
					began := time.Now()
					w := f.pendingWork()
					worst = max(worst, time.Since(began))
					checks++
					if w.Count > 0 {
						break
					}
					if !w.Incomplete || checks > 200 {
						t.Fatalf("%s, %d streams: check %d = %+v", why, streams, checks, w)
					}
				}
				fmt.Printf("reach %-20s streams %-4d single pass %-5v checks %-3d mean %-8v worst %v\n", why, streams, single, checks,
					(time.Since(start) / time.Duration(checks)).Round(time.Millisecond), worst.Round(time.Millisecond))
			}
			// And by polls alone, from the start of the line.
			f.cmds.sweeps = claimSweeps{}
			for polls := 1; ; polls++ {
				began := time.Now()
				got := f.poll(10)
				fmt.Printf("reach %-20s streams %-4d poll %d found %d in %v\n", why, streams, polls, len(got), time.Since(began).Round(time.Millisecond))
				if len(got) > 0 {
					break
				}
				if polls > 200 {
					t.Fatal("never found")
				}
			}
			if _, err := db.ExecContext(ctx, `DELETE FROM commands WHERE tenant_id = $1`, tenant.String()); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestSharedClaimReach is TestBoundedClaimReach for the shared poll: the jobs
// in front, of 1, 20 and 200 organizations, ask for a tool the sensor does
// not have.
func TestSharedClaimReach(t *testing.T) {
	depth, _ := strconv.Atoi(os.Getenv("CLAIM_REACH_BENCH"))
	if depth <= 0 {
		depth = 2000 // a small run that checks the measurement itself; the variable sets the real depth
	}
	db := testdb.PrivateDatabase(t, "shared_reach", "../../../migrations")
	ctx := context.Background()
	tool, missing := uniqueTool(), uniqueTool()
	sensor := seedSharedSensor(ctx, t, db, sharedSensorSeed{tools: []string{tool}})
	for _, n := range []int{1, 20, 200} {
		orgs := seedTenants(ctx, t, db, n)
		seedSharedJobs(ctx, t, db, orgs, depth/n, missing, "pending", nil)
		want := seedSharedJob(ctx, t, db, orgs[n-1], sharedJobSeed{tool: tool, platform: true})
		if _, err := db.ExecContext(ctx, `VACUUM ANALYZE commands`); err != nil {
			t.Fatal(err)
		}
		repo := NewCommandRepository(&DB{DB: db})
		start, polls := time.Now(), 0
		for {
			polls++
			got, err := repo.GetSharedPendingForSensor(ctx, sensor, nil, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) == 1 && got[0].ID == want {
				break
			}
			if len(got) != 0 || polls > 200 {
				t.Fatalf("poll %d offered %d jobs", polls, len(got))
			}
		}
		fmt.Printf("reach shared, organizations %-4d polls %d mean %v\n", n, polls, (time.Since(start) / time.Duration(polls)).Round(time.Millisecond))
		if _, err := db.ExecContext(ctx, `DELETE FROM commands`); err != nil {
			t.Fatal(err)
		}
	}
}
