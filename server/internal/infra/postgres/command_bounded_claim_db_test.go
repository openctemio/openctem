package postgres

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/lib/pq"

	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The bounded read (command_bounded_claim.go): its work does not grow with
// the queue, it reaches every command, and running out of its share never
// offers a command the gates refuse. Requires DATABASE_URL.

// blockRun adds n pending nuclei commands of run, two hours old, that all
// wait for a host a running command of the organization holds.
func (f *fairFixture) blockRun(run string, n int) {
	f.t.Helper()
	const host = "held.example.test"
	holder := f.addTool(run, "nuclei", 1, 3*time.Hour)
	f.hold(holder, time.Hour, 0)
	if _, err := f.db.ExecContext(f.ctx, `UPDATE commands SET host_keys = ARRAY[$1::text] WHERE id = $2`, host, holder.String()); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.db.ExecContext(f.ctx, `
		INSERT INTO commands (tenant_id, type, priority, payload, status, created_at, host_keys)
		SELECT $1, 'scan', 'normal', jsonb_build_object('scanner', 'nuclei', 'scan_run_id', $2::text, 'targets', jsonb_build_array('b' || g)),
		       'pending', NOW() - INTERVAL '2 hours' + make_interval(secs => g * 0.001), ARRAY[$4::text]
		FROM generate_series(1, $3::int) g`, f.tenant.String(), run, n, host); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fairFixture) pendingWork() sensordom.PendingWork {
	f.t.Helper()
	w, err := f.cmds.PendingWorkForSensor(f.ctx, f.tenant, f.sensor, nil, 100)
	if err != nil {
		f.t.Fatalf("doorbell: %v", err)
	}
	return w
}

// A command behind more unclaimable ones of its stream than several polls
// read is reached, and nothing else is ever offered on the way: not the
// commands waiting for their host, nor, behind them, a command pinned to
// another sensor, one of a zone the sensor is not in, one for a tool it lacks
// or another organization's command of the same run.
func TestBoundedClaim_ReachesCommandBehindUnclaimableOnes(t *testing.T) {
	f := newFairFixture(t)
	peer := seedZoneSensor(f.ctx, t, f.db, &f.tenant, "peer", zoneSensorOpts{tools: []string{"nuclei"}})
	zone := newTestZone(t, f.tenant, "z", false, "10.9.0.0/16")
	if err := NewScanZoneRepository(&DB{DB: f.db}).Create(f.ctx, zone); err != nil {
		t.Fatal(err)
	}
	other := seedTestTenant(f.ctx, t, f.db)
	run := shared.NewID().String()
	f.cmds.sweeps.passes = 1
	f.blockRun(run, claimReadBudget+2*sweepRows+sweepRows/2)

	pinned := f.addTool(run, "nuclei", 1, time.Hour)
	zoned := f.addTool(run, "nuclei", 1, time.Hour)
	f.addTool(run, "naabu", 1, time.Hour)
	foreign := f.addTool(run, "nuclei", 1, time.Hour)
	for _, u := range []struct {
		set string
		arg shared.ID
		id  shared.ID
	}{{"sensor_id", peer, pinned}, {"scan_zone_id", zone.ID, zoned}, {"tenant_id", other, foreign}} {
		if _, err := f.db.ExecContext(f.ctx, `UPDATE commands SET `+u.set+` = $1 WHERE id = $2`, u.arg.String(), u.id.String()); err != nil {
			t.Fatal(err)
		}
	}
	want := f.addTool(run, "nuclei", 1, 0)

	reached := 0
	for i := 1; i <= 12; i++ {
		for _, id := range f.poll(10) {
			if id != want {
				t.Fatalf("poll %d offered %v, which this sensor may not claim now", i, id)
			}
			if reached == 0 {
				reached = i
			}
		}
	}
	if reached == 0 || reached > 3 {
		t.Fatalf("the claimable command was first offered by poll %d, want one of the first 3", reached)
	}
}

// The doorbell sweeps on by itself, says that it is not done yet, and the poll starts where the doorbell
// found work: a sensor that polls only when it is told still gets there.
func TestBoundedClaim_DoorbellFindsAndPollFollows(t *testing.T) {
	f := newFairFixture(t)
	run := shared.NewID().String()
	f.cmds.sweeps.passes = 1
	f.blockRun(run, claimReadBudget+sweepRows+sweepRows/2)
	want := f.addTool(run, "nuclei", 1, 0)
	if w := f.pendingWork(); w.Count != 0 || !w.Incomplete {
		t.Fatalf("first doorbell = %+v, want nothing found and incomplete", w)
	}
	for range 2 { // it stays found
		if w := f.pendingWork(); w.Count != 1 || w.Incomplete {
			t.Fatalf("doorbell = %+v, want the claimable command", w)
		}
	}
	if got := f.poll(10); !slices.Equal(got, []shared.ID{want}) {
		t.Fatalf("the poll after the ring offered %v, want %v", got, want)
	}
}

// Fail closed: with nothing claimable, no poll and no doorbell of a whole
// walk through the queue offers anything, and a claim by those ids gets
// nothing.
func TestBoundedClaim_NothingClaimableStaysUnclaimed(t *testing.T) {
	f := newFairFixture(t)
	run := shared.NewID().String()
	f.blockRun(run, claimReadBudget+claimReadBudget/2)
	for i := range 3 {
		if got := f.poll(10); len(got) != 0 {
			t.Fatalf("poll %d offered %d commands whose host is held", i, len(got))
		}
		if w := f.pendingWork(); w.Count != 0 || w.Incomplete {
			t.Fatalf("doorbell %d = %+v, want nothing claimable, for certain", i, w)
		}
	}
	var ids []string
	if err := f.db.QueryRowContext(f.ctx, `SELECT array_agg(id::text) FROM (SELECT id FROM commands
		WHERE tenant_id = $1 AND status = 'pending' ORDER BY created_at LIMIT 20) q`, f.tenant.String()).Scan(pq.Array(&ids)); err != nil {
		t.Fatal(err)
	}
	want := make([]shared.ID, 0, len(ids))
	for _, s := range ids {
		id, err := shared.IDFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, id)
	}
	if got, err := f.cmds.ClaimManyForSensor(f.ctx, f.tenant, f.sensor, nil, want); err != nil || len(got) != 0 {
		t.Fatalf("claimed %v, %v; want none", got, err)
	}
}

// Positions belong to a sensor in its organization: another organization's
// sensor given a position of this queue reads nothing of it.
func TestBoundedClaim_PositionsAreTenantScoped(t *testing.T) {
	f := newFairFixture(t)
	run := shared.NewID().String()
	f.cmds.sweeps.passes = 1
	f.blockRun(run, claimReadBudget+sweepRows+10)
	runnable := f.addTool(run, "nuclei", 1, 0)
	f.poll(10)
	at := f.cmds.sweeps.state(claimWalker{tenant: f.tenant, sensor: f.sensor})
	if at.at == (sweepPosition{}) {
		t.Fatal("no position after a scan of a part of the line")
	}
	other := seedTestTenant(f.ctx, t, f.db)
	otherSensor := seedZoneSensor(f.ctx, t, f.db, &other, "other", zoneSensorOpts{tools: []string{"nuclei"}})
	walker := claimWalker{tenant: other, sensor: otherSensor}
	if f.cmds.sweeps.state(walker).at != (sweepPosition{}) {
		t.Fatal("another organization's sensor has a position")
	}
	at.kept = commandIDStrings([]shared.ID{runnable})
	f.cmds.sweeps.keep(walker, at)
	got, err := f.cmds.GetPendingForSensor(f.ctx, other, &otherSensor, nil, 10)
	if err != nil || len(got) != 0 {
		t.Fatalf("another organization's sensor was offered %d commands, %v; want none", len(got), err)
	}
}

// addBlocked adds n pending commands of a new run at priority that wait for
// blockRun's host, created now.
func (f *fairFixture) addBlocked(priority string, n int) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, `
		INSERT INTO commands (tenant_id, type, priority, payload, status, created_at, host_keys)
		SELECT $1, 'scan', $2, jsonb_build_object('scanner', 'nuclei', 'scan_run_id', $3::text, 'targets', jsonb_build_array('n' || g)),
		       'pending', NOW() - INTERVAL '3 hours', ARRAY['held.example.test']
		FROM generate_series(1, $4::int) g`, f.tenant.String(), priority, shared.NewID().String(), n); err != nil {
		f.t.Fatal(err)
	}
}

// The wait of a runnable command is bounded while blocked commands that rank
// before it keep arriving, in new streams of a higher priority: each poll
// scans sweepRows of the line, so it is offered after at most (rows in the
// line + rows that arrive) / sweepRows polls, and one more that wraps.
func TestBoundedClaim_ReachedWhileHigherRankedOnesArrive(t *testing.T) {
	f := newFairFixture(t)
	f.cmds.sweeps.passes = 1
	run := shared.NewID().String()
	const depth, arrive = 3 * sweepRows, sweepRows / 2
	f.blockRun(run, depth)
	want := f.addTool(run, "nuclei", 1, 0)
	// limit polls scan what is there and what arrives before the last one.
	limit := depth/(sweepRows-arrive) + 2
	for i := 1; i <= limit; i++ {
		f.addBlocked("critical", arrive)
		if got := f.poll(10); slices.Contains(got, want) {
			return
		} else if len(got) != 0 {
			t.Fatalf("poll %d offered %v, want nothing or %v", i, got, want)
		}
	}
	t.Fatalf("the runnable command was not offered by %d polls", limit)
}

// A head that offers a full poll every second time, so that its stream is not
// short then, neither resets the sweep nor takes the stream out of the
// line, and a command found while that head ranks before it is offered once
// the head is blocked again.
func TestBoundedClaim_AlternatingHeadDoesNotResetTheSweep(t *testing.T) {
	// With another stream blocked, the polls of a free head still sweep. With
	// none, a poll of a free head ends the call with every head offered and
	// nothing blocked: that is the poll that must leave the position where the
	// last sweep put it, not send the next sweep back to the start.
	for _, otherBlocked := range []bool{true, false} {
		name := "nothing else blocked"
		if otherBlocked {
			name = "another stream blocked"
		}
		t.Run(name, func(t *testing.T) {
			f := newFairFixture(t)
			f.cmds.sweeps.passes = 1
			run := shared.NewID().String()
			f.blockRun(run, 3*sweepRows)
			want := f.addTool(run, "nuclei", 1, 0)
			// ARRAY(...) reads the ten ids once. With IN the planner may read them again
			// for every command when it believes the table is almost empty.
			free := func(on bool) {
				t.Helper()
				if _, err := f.db.ExecContext(f.ctx, `UPDATE commands SET host_keys = CASE WHEN $2 THEN NULL ELSE ARRAY['held.example.test'] END
					WHERE id = ANY(ARRAY(SELECT id FROM commands WHERE tenant_id = $1 AND status = 'pending' ORDER BY created_at, id LIMIT 10))`,
					f.tenant.String(), on); err != nil {
					t.Fatal(err)
				}
			}
			if otherBlocked {
				f.addBlocked("low", claimReadBudget+sweepRows)
			}
			for i := 1; i <= 2*(5+1); i++ {
				free(i%2 == 0)
				got := f.poll(10)
				if slices.Contains(got, want) {
					return
				}
				if i%2 == 0 && len(got) != 10 {
					t.Fatalf("poll %d offered %d commands of the free head, want 10", i, len(got))
				}
				if w := f.pendingWork(); i%2 == 0 && w.Count == 0 {
					t.Fatalf("doorbell %d counted nothing with a free head", i)
				}
			}
			t.Fatal("the runnable command was never offered")
		})
	}
}

// The whole way: the check is slow and the job is behind blocked ones. The
// doorbell of a sensor with free slots never advises the back-off while the
// check has not got to the end, reports the job once it is found, and the
// claim gets it. In all at most depth / sweepRows + 1 heartbeats, each an
// idle interval apart.
func TestDoorbell_SlowCheckStillGetsJobBehindBlockedOnes(t *testing.T) {
	f := newFairFixture(t)
	f.cmds.sweeps.passes = 1
	run := shared.NewID().String()
	const depth = 2 * sweepRows
	f.blockRun(run, claimReadBudget+depth)
	want := f.addTool(run, "nuclei", 1, 0)
	cfg := sensorapp.DefaultDoorbellConfig()
	cfg.SlowQuery = time.Nanosecond
	cfg.QueryTimeout = 30 * time.Second
	cfg = cfg.Normalized(90*time.Second, 3*time.Minute)
	d := sensorapp.NewDoorbell(f.cmds, cfg, logger.NewNop())
	svc := commandapp.NewService(f.cmds, logger.NewNop())
	var waited time.Duration
	for i := 1; i <= depth/sweepRows+1; i++ {
		h := d.Ring(f.ctx, sensorapp.DoorbellRequest{Aware: true, Identity: sensorapp.SensorIdentity{
			Sensor: &sensordom.Sensor{ID: f.sensor, TenantID: &f.tenant, Status: sensordom.SensorStatusActive},
		}})
		if h.PendingJobs == 0 {
			if h.NextHeartbeatSeconds != int(cfg.IdleInterval/time.Second) {
				t.Fatalf("heartbeat %d advised %d s before the check got to the end, want the idle interval", i, h.NextHeartbeatSeconds)
			}
			waited += time.Duration(h.NextHeartbeatSeconds) * time.Second
			continue
		}
		got, err := svc.Claim(f.ctx, commandapp.ClaimInput{TenantID: f.tenant.String(), SensorID: f.sensor.String(), MaxJobs: 5, Limit: 1})
		if err != nil || len(got) != 1 || got[0].ID != want {
			t.Fatalf("claim after the ring: %d commands, %v; want the runnable one", len(got), err)
		}
		if limit := time.Duration(depth/sweepRows) * cfg.IdleInterval; waited > limit {
			t.Fatalf("claimed after %v, want at most %v", waited, limit)
		}
		return
	}
	t.Fatal("the doorbell never reported the job")
}

// The next page of a claim goes past the commands of the first one, also
// when they are the whole share of their stream.
func TestBoundedClaim_ExcludedCommandsDoNotUseTheShare(t *testing.T) {
	f := newFairFixture(t)
	// 200 single-command runs: a share of ten each for a poll of ten.
	for range claimReadBudget / 10 {
		f.addTool(shared.NewID().String(), "nuclei", 1, time.Minute)
	}
	run := shared.NewID().String()
	var queue []shared.ID
	for range 45 {
		id := f.addTool(run, "nuclei", 1, 2*time.Minute)
		queue = append(queue, id)
	}
	if _, err := f.db.ExecContext(f.ctx, `UPDATE commands SET priority = 'critical' WHERE id = ANY($1::uuid[])`,
		pq.Array(commandIDStrings(queue))); err != nil {
		t.Fatal(err)
	}
	next, err := f.cmds.GetPendingForSensorExcluding(f.ctx, f.tenant, &f.sensor, nil, 10, queue[:30])
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		if i >= len(next) || next[i].ID != queue[30+i] {
			t.Fatalf("the page after 30 excluded commands is not the critical run's next ten (got %d)", len(next))
		}
	}
}

// A run queued behind far more commands of an older run than one poll reads
// still gets its turn in the same poll.
func TestBoundedClaim_SmallRunBehindDeepRun(t *testing.T) {
	f := newFairFixture(t)
	deep := shared.NewID().String()
	if _, err := f.db.ExecContext(f.ctx, `
		INSERT INTO commands (tenant_id, type, priority, payload, status, created_at)
		SELECT $1, 'scan', 'normal', jsonb_build_object('scanner', 'nuclei', 'scan_run_id', $2::text, 'targets', jsonb_build_array('d' || g)),
		       'pending', NOW() - INTERVAL '10 minutes' + make_interval(secs => g * 0.001)
		FROM generate_series(1, $3::int) g`, f.tenant.String(), deep, 2*claimReadBudget); err != nil {
		t.Fatal(err)
	}
	small := f.addTool(shared.NewID().String(), "nuclei", 1, 0)
	if got := f.poll(2); len(got) != 2 || got[1] != small {
		t.Fatalf("poll of two = %v, want the deep run's first command and then %v", got, small)
	}
}

// One poll reads the same number of commands from a queue ten times as deep.
func TestBoundedClaim_WorkDoesNotGrowWithTheQueue(t *testing.T) {
	db := testdb.PrivateDatabase(t, "bounded_claim", "../../../migrations")
	ctx := context.Background()
	f := &fairFixture{db: db, ctx: ctx, cmds: NewCommandRepository(&DB{DB: db}), t: t}
	f.tenant = seedTestTenant(ctx, t, db)
	f.sensor = seedZoneSensor(ctx, t, db, &f.tenant, "bounded", zoneSensorOpts{tools: []string{"nuclei", "dnsx"}})
	f.reportSpeeds(0)
	seedClaimHistory(ctx, t, db, f.tenant, f.sensor, 2000)

	read := func() float64 {
		t.Helper()
		analyzeCommands(ctx, t, db)
		where, args := pendingForSensorWhere(f.tenant, &f.sensor, nil)
		query, args := fairPendingQuery(claimRead{where: where, args: args, withSensor: true}, 20)
		rows, indexes := commandRowsRead(ctx, t, db, query, args...)
		if !indexes["idx_commands_claim_streams"] {
			t.Errorf("the poll did not use idx_commands_claim_streams (used %v)", indexes)
		}
		return rows
	}
	seedClaimBacklog(ctx, t, db, f.tenant, 0, 1000, false)
	before := read()
	seedClaimBacklog(ctx, t, db, f.tenant, 1000, 10000, false)
	if after := read(); after > before*1.2 {
		t.Fatalf("a poll read %.0f rows of commands with 1,000 pending and %.0f with 10,000", before, after)
	}
}

// The shared poll reaches an organization's job behind more jobs this sensor
// cannot run than it reads at once, while other organizations' jobs keep
// being offered, and never offers one of the others.
func TestSharedClaim_ReachesJobBehindUnclaimableOnes(t *testing.T) {
	db := testdb.PrivateDatabase(t, "shared_bounded", "../../../migrations")
	ctx := context.Background()
	repo := NewCommandRepository(&DB{DB: db})
	tool, missing := uniqueTool(), uniqueTool()
	sensor := seedSharedSensor(ctx, t, db, sharedSensorSeed{tools: []string{tool}})
	orgs := seedTenants(ctx, t, db, 2)
	repo.sweeps.passes = 1
	seedSharedJobs(ctx, t, db, orgs[:1], sharedReadBudget/2+2*sweepRows, missing, string(command.CommandStatusPending), nil)
	want := seedSharedJob(ctx, t, db, orgs[0], sharedJobSeed{tool: tool, platform: true})
	seedSharedJobs(ctx, t, db, orgs[1:], 30, tool, string(command.CommandStatusPending), nil)

	reached := 0
	for i := 1; i <= 8; i++ {
		cands, err := repo.GetSharedPendingForSensor(ctx, sensor, nil, 10)
		if err != nil {
			t.Fatal(err)
		}
		others := 0
		for _, c := range cands {
			switch {
			case c.ID == want && reached == 0:
				reached = i
			case c.ID == want:
			case c.TenantID == orgs[0]:
				t.Fatalf("poll %d offered a job for a tool the sensor does not have", i)
			default:
				others++
			}
		}
		if others == 0 {
			t.Fatalf("poll %d offered none of the other organization's jobs", i)
		}
	}
	if reached == 0 || reached > 3 {
		t.Fatalf("the claimable shared job was first offered by poll %d, want one of the first 3", reached)
	}
}
