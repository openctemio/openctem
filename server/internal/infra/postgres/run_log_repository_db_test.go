package postgres

// Scan run log storage against the real SQL: a task is stored once (a
// replayed complete stores nothing), proxy endpoint ids the platform did not
// hand the task are dropped, a run read and a lookup see only the caller's
// organization, a lookup by address matches a target address and the source
// address, the window bounds it, and tasks about a finding are left out
// unless the caller may read them.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	apprunlog "github.com/openctemio/openctem/server/internal/app/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// oneQuestion asks the store one question at a time.
type oneQuestion struct{ *RunLogRepository }

func (r oneQuestion) Lookup(ctx context.Context, tenantID shared.ID, q runlog.Query) ([]runlog.Match, error) {
	found, err := r.RunLogRepository.Lookup(ctx, tenantID, nil, []runlog.Query{q})
	if err != nil {
		return nil, err
	}
	return found[0].Matches, nil
}

func (r oneQuestion) Jobs(ctx context.Context, tenantID shared.ID, q runlog.Query) ([]runlog.JobMatch, int, error) {
	jobs, _, err := r.Window(ctx, tenantID, nil, q.From, q.To)
	if err != nil {
		return nil, 0, err
	}
	runlog.NewestFirst(jobs)
	found, unread, err := r.RunLogRepository.Jobs(ctx, tenantID, []runlog.Query{q}, jobs)
	return found, len(unread), err
}

func TestRunLog_SaveReadLookup_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := oneQuestion{NewRunLogRepository(&DB{DB: f.db})}
	s1 := f.sensor(t, f.tenant, "edge")
	run := seedCounterRun(f.ctx, t, f.runs, f.tenant, f.scan)
	cmd := f.command(t, f.tenant, run.ID, &s1, "completed", map[string]any{"scanner": "nuclei"})

	at := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	runID := run.ID
	entry := runlog.Entry{
		TenantID: f.tenant, CommandID: cmd, ScanRunID: &runID, StepKey: "scan", SensorID: &s1,
		SeenIP: netip.MustParseAddr("198.51.100.7"), CompletedAt: at.Add(time.Hour),
		Log: runlog.Log{
			Tool: "nuclei", ToolVersion: "3.4.2", Via: runlog.ViaDirect,
			Endpoints: []uuid.UUID{uuid.New()}, // never handed to this task: dropped
			Checks:    []string{"cve-2024-0001", "tech-detect"}, ChecksTotal: 2, HostsTotal: 2,
			Hosts: []runlog.Host{
				{Host: "app.example.com", Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}, Requests: 512, Connections: 40,
					FirstAt: at.Add(time.Minute), LastAt: at.Add(9 * time.Minute), Status: runlog.Status{S2xx: 300, S4xx: 150}, ChecksTotal: 2},
				{Host: "203.0.113.9", Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.9")}, Requests: 3,
					FirstAt: at, LastAt: at.Add(time.Minute), OutsideTargets: true},
			},
		},
	}
	stored, err := repo.Save(f.ctx, entry)
	if err != nil || !stored {
		t.Fatalf("save: %v %v", stored, err)
	}
	// A replayed complete stores nothing new.
	entry.Log.Hosts[0].Requests = 1
	if stored, err := repo.Save(f.ctx, entry); err != nil || stored {
		t.Fatalf("replay: %v %v", stored, err)
	}

	page, err := repo.ListForRun(f.ctx, f.tenant, run.ID, 10, 0)
	if err != nil || len(page.Tasks) != 1 || len(page.Hosts) != 2 || page.HostsTotal != 2 {
		t.Fatalf("run read: %+v %v", page, err)
	}
	task := page.Tasks[0]
	if task.Tool != "nuclei" || task.SeenIP != "198.51.100.7" || len(task.Checks) != 2 || task.SensorID == nil || *task.SensorID != s1 || task.SensorName == "" {
		t.Fatalf("task: %+v", task)
	}
	if h := page.Hosts[0]; h.Host.Host != "app.example.com" || h.Requests != 512 || h.Status.S4xx != 150 || len(h.Addrs) != 1 {
		t.Fatalf("first host (most requests first): %+v", h)
	}
	if !page.Hosts[1].OutsideTargets {
		t.Fatalf("outside host not marked: %+v", page.Hosts[1])
	}
	var eps int
	if err := f.db.QueryRowContext(f.ctx, `SELECT cardinality(endpoint_ids) FROM scan_run_logs WHERE tenant_id = $1 AND command_id = $2`,
		f.tenant.String(), cmd.String()).Scan(&eps); err != nil || eps != 0 {
		t.Fatalf("unhanded endpoint kept: %d %v", eps, err)
	}

	window := runlog.Query{From: at.Add(-time.Hour), To: at.Add(2 * time.Hour), Limit: 10}
	byHost := window
	byHost.Host = "app.example.com"
	if m, err := repo.Lookup(f.ctx, f.tenant, byHost); err != nil || len(m) != 1 || m[0].Kind != runlog.MatchTarget || m[0].Requests != 512 {
		t.Fatalf("lookup by host: %+v %v", m, err)
	}
	byTargetAddr := window
	byTargetAddr.Addr = netip.MustParseAddr("203.0.113.5")
	if m, err := repo.Lookup(f.ctx, f.tenant, byTargetAddr); err != nil || len(m) != 1 || m[0].Host != "app.example.com" {
		t.Fatalf("lookup by a target's address: %+v %v", m, err)
	}
	bySource := window
	bySource.Addr = netip.MustParseAddr("198.51.100.7")
	m, err := repo.Lookup(f.ctx, f.tenant, bySource)
	if err != nil || len(m) != 1 || m[0].Kind != runlog.MatchSource || m[0].Requests != 515 || m[0].Hosts != 2 {
		t.Fatalf("lookup by source address: %+v %v", m, err)
	}
	// Outside the window: nothing.
	late := byHost
	late.From, late.To = at.Add(48*time.Hour), at.Add(72*time.Hour)
	if m, err := repo.Lookup(f.ctx, f.tenant, late); err != nil || len(m) != 0 {
		t.Fatalf("lookup outside the window: %+v %v", m, err)
	}

	// Another organization sees nothing: not the run, not a lookup.
	stranger, _ := seedCounterScan(f.ctx, t, f.db)
	if page, err := repo.ListForRun(f.ctx, stranger, run.ID, 10, 0); err != nil || len(page.Tasks) != 0 || len(page.Hosts) != 0 {
		t.Fatalf("other organization run read: %+v %v", page, err)
	}
	for _, q := range []runlog.Query{byHost, byTargetAddr, bySource} {
		if m, err := repo.Lookup(f.ctx, stranger, q); err != nil || len(m) != 0 {
			t.Fatalf("other organization lookup %+v: %+v %v", q, m, err)
		}
	}

	// A task about a finding is left out unless the caller may read it.
	cmd2 := f.command(t, f.tenant, run.ID, &s1, "completed", map[string]any{"scanner": "nuclei"})
	if _, err := repo.Save(f.ctx, runlog.Entry{TenantID: f.tenant, CommandID: cmd2, AboutFinding: true, CompletedAt: at.Add(time.Hour),
		Log: runlog.Log{Via: runlog.ViaUnknown, Hosts: []runlog.Host{{Host: "retest.example.com", FirstAt: at, LastAt: at}}}}); err != nil {
		t.Fatalf("save finding task: %v", err)
	}
	q := window
	q.Host = "retest.example.com"
	if m, err := repo.Lookup(f.ctx, f.tenant, q); err != nil || len(m) != 0 {
		t.Fatalf("finding task shown without findings access: %+v %v", m, err)
	}
	q.IncludeFindingTasks = true
	if m, err := repo.Lookup(f.ctx, f.tenant, q); err != nil || len(m) != 1 {
		t.Fatalf("finding task with findings access: %+v %v", m, err)
	}

	// Paging past the end still tells the total.
	if page, err := repo.ListForRun(f.ctx, f.tenant, run.ID, 10, 50); err != nil || len(page.Hosts) != 0 || page.HostsTotal != 2 {
		t.Fatalf("past the last page: %+v %v", page, err)
	}
}

// Coverage counts what a "no" cannot rest on: tasks a sensor took that have
// no run log or one without hosts, inside the window and organization only.
func TestRunLog_Coverage_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := oneQuestion{NewRunLogRepository(&DB{DB: f.db})}
	s1 := f.sensor(t, f.tenant, "edge")
	run := seedCounterRun(f.ctx, t, f.runs, f.tenant, f.scan)
	nuclei := func(status string) shared.ID {
		return f.command(t, f.tenant, run.ID, &s1, status, map[string]any{"scanner": "nuclei"})
	}
	now := time.Now().UTC()
	log := func(cmd shared.ID, seen, via string, hosts ...runlog.Host) {
		t.Helper()
		e := runlog.Entry{TenantID: f.tenant, CommandID: cmd, ScanRunID: &run.ID, CompletedAt: now, Log: runlog.Log{Via: via, Hosts: hosts, HostsTotal: len(hosts)}}
		if seen != "" {
			e.SeenIP = netip.MustParseAddr(seen)
		}
		if ok, err := repo.Save(f.ctx, e); err != nil || !ok {
			t.Fatalf("save: %v %v", ok, err)
		}
	}
	host := runlog.Host{Host: "app.example.com", Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}, FirstAt: now, LastAt: now}
	noAddr := host
	noAddr.Addrs = nil

	nuclei("pending")                                                // no sensor took it: not counted
	nuclei("running")                                                // its run log comes when it ends
	nuclei("failed")                                                 // sent something, reported nothing
	log(nuclei("completed"), "198.51.100.7", runlog.ViaDirect)       // checks only, no host
	log(nuclei("completed"), "198.51.100.7", runlog.ViaDirect, host) // full
	log(nuclei("completed"), "", runlog.ViaShared, host)             // full, its address is not known
	log(nuclei("completed"), "198.51.100.7", runlog.ViaDirect, noAddr)
	f.command(t, f.tenant, run.ID, &s1, "completed", map[string]any{"scanner": "subfinder"})

	window := runlog.Query{Host: "app.example.com", From: now.Add(-time.Hour), To: now.Add(time.Hour)}
	count := func(tenant shared.ID, q runlog.Query) map[string]runlog.ToolCoverage {
		t.Helper()
		out := map[string]runlog.ToolCoverage{}
		if q == (runlog.Query{}) {
			got, err := repo.Coverage(f.ctx, tenant, run.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range got {
				out[c.Tool] = c
			}
			return out
		}
		jobs, _, err := repo.Window(f.ctx, tenant, nil, q.From, q.To)
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range jobs {
			c := out[j.Tool]
			c.Tool = j.Tool
			j.Count(q, &c)
			out[j.Tool] = c
		}
		return out
	}
	byAddr := window
	byAddr.Host, byAddr.Addr = "", netip.MustParseAddr("203.0.113.5")
	byRun := runlog.Query{}
	for name, c := range map[string]struct {
		q    runlog.Query
		want runlog.ToolCoverage
	}{
		"by host":    {window, runlog.ToolCoverage{Tool: "nuclei", Tasks: 6, Unrecorded: 3}},
		"by address": {byAddr, runlog.ToolCoverage{Tool: "nuclei", Tasks: 6, Unrecorded: 4, UnknownSource: 1}},
		"by run":     {byRun, runlog.ToolCoverage{Tool: "nuclei", Tasks: 6, Unrecorded: 3}},
	} {
		got := count(f.tenant, c.q)
		if got["nuclei"] != c.want || got["subfinder"].Tasks != 1 {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
	// SECURITY: another organization's tasks are never counted.
	for _, q := range []runlog.Query{window, byAddr, byRun} {
		if got := count(shared.NewID(), q); len(got) != 0 {
			t.Errorf("another organization sees %+v", got)
		}
	}
	// Nothing before they started; after they ended only the running one.
	if got := count(f.tenant, runlog.Query{From: now.Add(-3 * time.Hour), To: now.Add(-2 * time.Hour)}); len(got) != 0 {
		t.Errorf("before the tasks: %+v", got)
	}
	if got := count(f.tenant, runlog.Query{From: now.Add(2 * time.Hour), To: now.Add(3 * time.Hour)}); got["nuclei"].Tasks != 1 {
		t.Errorf("after the tasks: %+v", got)
	}
}

// One job over two hosts, the second without an open port: the run log names
// the first only, and the job is found for the second by its own targets.
func TestRunLog_JobsOfALookup_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := oneQuestion{NewRunLogRepository(&DB{DB: f.db})}
	edge := f.sensor(t, f.tenant, "edge")
	if _, err := f.db.ExecContext(f.ctx, `UPDATE sensors SET ip_address = '198.51.100.7' WHERE id = $1`, edge.String()); err != nil {
		t.Fatal(err)
	}
	run := seedCounterRun(f.ctx, t, f.runs, f.tenant, f.scan)
	add := func(status string, sensor *shared.ID, targets ...string) shared.ID {
		return f.command(t, f.tenant, run.ID, sensor, status, map[string]any{"scanner": "naabu", "targets": targets})
	}
	both := add("completed", &edge, "192.0.2.1", "192.0.2.2")
	now := time.Now().UTC()
	runID := run.ID
	if _, err := repo.Save(f.ctx, runlog.Entry{TenantID: f.tenant, CommandID: both, ScanRunID: &runID, SensorID: &edge,
		SeenIP: netip.MustParseAddr("198.51.100.7"), CompletedAt: now, Log: runlog.Log{Tool: "naabu", Via: runlog.ViaDirect, HostsTotal: 1,
			Hosts: []runlog.Host{{Host: "192.0.2.1", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Requests: 1, FirstAt: now, LastAt: now}}}}); err != nil {
		t.Fatal(err)
	}
	ranged := add("completed", &edge, "192.0.2.128/25")
	running := add("running", &edge, "203.0.113.1")
	failed := add("failed", &edge, "203.0.113.2")
	add("pending", nil, "203.0.113.3")
	unreadable := add("completed", &edge)
	shared2 := add("completed", nil, "203.0.113.4")
	otherTenant, _ := seedCounterScan(f.ctx, t, f.db)

	ask := func(tenant shared.ID, addr string, from, to time.Time) map[shared.ID]runlog.JobMatch {
		t.Helper()
		jobs, unread, err := repo.Jobs(f.ctx, tenant, runlog.Query{Addr: netip.MustParseAddr(addr), From: from, To: to})
		if err != nil || unread != 0 {
			t.Fatal(unread, err)
		}
		out := map[shared.ID]runlog.JobMatch{}
		for _, j := range jobs {
			if j.Task.CommandID == unreadable && j.Held[0] != runlog.HeldUnknown {
				t.Errorf("%s: a job without targets reads as %d", addr, j.Held[0])
			}
			if j.Held[0] == runlog.HeldYes {
				out[j.Task.CommandID] = j
			}
		}
		return out
	}
	from, to := now.Add(-time.Hour), now.Add(time.Hour)
	for addr, want := range map[string]shared.ID{
		"192.0.2.2": both, "192.0.2.200": ranged, "203.0.113.1": running, "203.0.113.2": failed, "203.0.113.4": shared2,
	} {
		got := ask(f.tenant, addr, from, to)
		if _, ok := got[want]; !ok || len(got) != 1 {
			t.Errorf("%s: %d jobs, want the one that had it", addr, len(got))
		}
	}
	if got := ask(f.tenant, "203.0.113.3", from, to); len(got) != 0 {
		t.Errorf("a job no sensor took counts: %+v", got)
	}
	if got := ask(f.tenant, "192.0.2.2", now.Add(-3*time.Hour), now.Add(-2*time.Hour)); len(got) != 0 {
		t.Errorf("a job outside the window counts: %+v", got)
	}
	if got := ask(otherTenant, "192.0.2.2", from, to); len(got) != 0 {
		t.Errorf("another organization's job is found: %+v", got)
	}
	if j := ask(f.tenant, "203.0.113.1", from, to)[running]; j.Status != "running" || j.Task.SeenIP != "198.51.100.7" ||
		j.Task.Via != runlog.ViaDirect || j.Task.SensorName == "" || j.To.Before(j.From) {
		t.Errorf("running job: %+v", j)
	}
	if j := ask(f.tenant, "203.0.113.4", from, to)[shared2]; j.Task.Via != runlog.ViaShared || j.Task.SeenIP != "" || j.Task.SensorID != nil {
		t.Errorf("a shared sensor is told: %+v", j.Task)
	}
	// With a proxy pool, a job without a run log does not claim a route.
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO proxy_pools (id, tenant_id, name) VALUES ($1, $2, 'pool')`,
		shared.NewID().String(), f.tenant.String()); err != nil {
		t.Fatal(err)
	}
	if j := ask(f.tenant, "203.0.113.1", from, to)[running]; j.Task.Via != runlog.ViaUnknown || j.Task.SeenIP != "" {
		t.Errorf("a job with an unknown route: %+v", j.Task)
	}
	// A name is found by the address the inventory holds for it.
	if _, err := f.db.ExecContext(f.ctx, `
		WITH n AS (INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, 'quiet.example.com', 'subdomain') RETURNING id),
		     a AS (INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, '192.0.2.2', 'ip_address') RETURNING id)
		INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type)
		SELECT $1, n.id, a.id, 'resolves_to' FROM n, a`, f.tenant.String()); err != nil {
		t.Fatal(err)
	}
	jobs, _, err := repo.Jobs(f.ctx, f.tenant, runlog.Query{Host: "quiet.example.com", From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, j := range jobs {
		found = found || j.Task.CommandID == both && j.Held[0] == runlog.HeldYes
	}
	if !found {
		t.Errorf("the name's address was among the targets, %d jobs do not say so", len(jobs))
	}
}

// betweenReads runs do after a lookup picked its jobs and before it reads them.
type betweenReads struct {
	*RunLogRepository
	do func()
}

func (b betweenReads) Jobs(ctx context.Context, tenantID shared.ID, qs []runlog.Query, jobs []runlog.WindowJob) ([]runlog.JobMatch, []runlog.WindowJob, error) {
	b.do()
	return b.RunLogRepository.Jobs(ctx, tenantID, qs, jobs)
}

// A sensor that took a job and gave it back may have sent requests: the answer
// for the job's host is never no, also when that happens during the lookup.
func TestRunLog_LookupOfAJobGivenBack_DB(t *testing.T) {
	const host = "192.0.2.10"
	exec := func(t *testing.T, f *runTasksFixture, q string, args ...any) {
		t.Helper()
		if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	release := func(t *testing.T, f *runTasksFixture, cmd, sensor shared.ID) {
		t.Helper()
		if ok, err := f.cmds.ReleaseForSensor(f.ctx, f.tenant, cmd, sensor.String(), "restart"); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	unclaim := func(t *testing.T, f *runTasksFixture, cmd, sensor shared.ID) {
		t.Helper()
		exec(t, f, `UPDATE commands SET status = 'acknowledged' WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), cmd.String())
		if ok, err := f.cmds.UnclaimForPlatform(f.ctx, f.tenant, cmd, sensor.String(), false); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	type step func(t *testing.T, f *runTasksFixture, cmd, sensor shared.ID)
	refuse := func(rule string) step {
		return func(t *testing.T, f *runTasksFixture, cmd, sensor shared.ID) {
			t.Helper()
			fence := command.Fence{SensorID: sensor.String(), Status: command.CommandStatusRunning, Epoch: 1}
			rec := command.RefusalRecord{SensorID: sensor.String(), Layer: "local", Rule: rule, At: time.Now()}
			if ok, err := f.cmds.RequeueRefused(f.ctx, f.tenant, cmd, fence, rec, "refused", nil); err != nil || !ok {
				t.Fatal(ok, err)
			}
		}
	}
	lostThenRefused := func(t *testing.T, f *runTasksFixture, cmd, sensor shared.ID) {
		t.Helper()
		release(t, f, cmd, sensor)
		exec(t, f, `UPDATE commands SET created_at = now() - interval '5 hours', status = 'failed', sensor_id = $3, acknowledged_at = now(),
			started_at = now(), completed_at = now(), lease_epoch = 2 WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), cmd.String(), sensor.String())
		if err := f.cmds.AppendRefusal(f.ctx, f.tenant, cmd, command.RefusalRecord{SensorID: sensor.String(), Layer: "local", Rule: "targets.allow", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name            string
		before, between step
		ask             string
		at              time.Duration // the window ends this much from now
		want            string
		unplaced        int
		incomplete      bool
	}{
		{name: "given back, not taken again", before: release, ask: host, want: apprunlog.AnswerNotRecorded, unplaced: 1},
		{name: "taken back by the platform", before: unclaim, ask: host, want: apprunlog.AnswerNotRecorded, unplaced: 1},
		{name: "given back during the lookup", between: release, ask: host, want: apprunlog.AnswerNotRecorded, unplaced: 1},
		{name: "removed during the lookup", between: func(t *testing.T, f *runTasksFixture, cmd, _ shared.ID) {
			exec(t, f, `DELETE FROM commands WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), cmd.String())
		}, ask: host, want: apprunlog.AnswerNotRecorded, incomplete: true},
		{name: "given back and taken again after the window", before: func(t *testing.T, f *runTasksFixture, cmd, sensor shared.ID) {
			release(t, f, cmd, sensor)
			exec(t, f, `UPDATE commands SET created_at = now() - interval '5 hours', status = 'running', sensor_id = $3, acknowledged_at = now(),
				started_at = now(), lease_epoch = 2 WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), cmd.String(), sensor.String())
		}, ask: host, at: -time.Hour, want: apprunlog.AnswerNotRecorded, unplaced: 1},
		{name: "taken once, after the window", before: func(t *testing.T, f *runTasksFixture, cmd, _ shared.ID) {
			exec(t, f, `UPDATE commands SET created_at = now() - interval '5 hours' WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), cmd.String())
		}, ask: host, at: -time.Hour, want: apprunlog.AnswerNo},
		{name: "given back, another host asked", before: release, ask: "192.0.2.11", want: apprunlog.AnswerNotRecorded},
		{name: "refused before it started", before: refuse("targets.allow"), ask: host, want: apprunlog.AnswerNo},
		{name: "stopped by the sensor's owner while it ran", before: refuse("kill_switch"), ask: host, want: apprunlog.AnswerNotRecorded, unplaced: 1},
		{name: "refused for a rule that is not known", before: refuse("unknown"), ask: host, want: apprunlog.AnswerNotRecorded, unplaced: 1},
		{name: "given back, then refused for good after the window", before: lostThenRefused, ask: host, at: -time.Hour, want: apprunlog.AnswerNotRecorded, unplaced: 1},
		{name: "given back, a window before the job", before: release, ask: host, at: -time.Hour, want: apprunlog.AnswerNo},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRunTasksFixture(t)
			sensor := f.sensor(t, f.tenant, "edge")
			run := seedCounterRun(f.ctx, t, f.runs, f.tenant, f.scan)
			cmd := f.command(t, f.tenant, run.ID, &sensor, "running", map[string]any{"scanner": "naabu", "targets": []string{host}})
			// As a claim leaves it.
			exec(t, f, `UPDATE commands SET lease_epoch = 1 WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), cmd.String())
			if c.before != nil {
				c.before(t, f, cmd, sensor)
			}
			repo := betweenReads{NewRunLogRepository(&DB{DB: f.db}), func() {
				if c.between != nil {
					c.between(t, f, cmd, sensor)
				}
			}}
			to := time.Now().Add(c.at + time.Minute)
			got, err := apprunlog.NewService(repo, nil).Lookup(f.ctx, f.tenant,
				apprunlog.LookupInput{Subject: c.ask, From: to.Add(-2 * time.Hour), To: to, IncludeFindingTasks: true})
			if err != nil || got.Answer != c.want || got.Unplaced != c.unplaced || got.Incomplete != c.incomplete {
				t.Errorf("%s, %d unplaced, incomplete %v, %v; want %s, %d, %v", got.Answer, got.Unplaced, got.Incomplete, err, c.want, c.unplaced, c.incomplete)
			}
		})
	}
}

// A batch of long target lists is short; a batch always holds a job.
func TestNextLookupBatch(t *testing.T) {
	sized := func(sizes ...int64) (jobs []runlog.WindowJob) {
		for _, s := range sizes {
			jobs = append(jobs, runlog.WindowJob{Size: s})
		}
		return jobs
	}
	small := sized(slices.Repeat([]int64{200}, 1200)...)
	long := sized(lookupBatchBytes*2, 300<<10, 300<<10, 100, 100)
	for _, c := range []struct {
		sizes []runlog.WindowJob
		want  []int
	}{{small, []int{500, 1000, 1200}}, {long, []int{1, 2, 5}}, {nil, nil}} {
		var got []int
		for at := 0; at < len(c.sizes); {
			at = nextLookupBatch(c.sizes, at)
			got = append(got, at)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("batches end at %v, want %v", got, c.want)
		}
	}
}

// A read past its time is ErrTooSlow.
func TestRunLog_LookupPastItsTime_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := oneQuestion{NewRunLogRepository(&DB{DB: f.db})}
	ctx, cancel := context.WithDeadline(f.ctx, time.Now().Add(-time.Second))
	defer cancel()
	q := runlog.Query{Host: "app.example.com", From: time.Now().Add(-time.Hour), To: time.Now()}
	if _, _, err := repo.RunLogRepository.Jobs(ctx, f.tenant, []runlog.Query{q}, []runlog.WindowJob{{ID: shared.NewID()}}); !errors.Is(err, runlog.ErrTooSlow) {
		t.Errorf("jobs: %v", err)
	}
	if _, err := repo.Lookup(ctx, f.tenant, q); !errors.Is(err, runlog.ErrTooSlow) {
		t.Errorf("lookup: %v", err)
	}
	if _, _, err := repo.Window(ctx, f.tenant, nil, q.From, q.To); !errors.Is(err, runlog.ErrTooSlow) {
		t.Errorf("window: %v", err)
	}
}

// A read stopped at any moment, also while its rows are read, is too slow and
// never another error.
func TestRunLog_LookupStoppedWhileReading_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := NewRunLogRepository(&DB{DB: f.db})
	edge := f.sensor(t, f.tenant, "edge")
	if _, err := f.db.ExecContext(f.ctx, `
		INSERT INTO commands (id, tenant_id, sensor_id, type, status, payload, created_at, expires_at, acknowledged_at, started_at, completed_at, lease_epoch)
		SELECT gen_random_uuid(), $1, $2, 'scan', 'completed', '{"scanner": "nuclei", "targets": ["app.example.com"]}', now(), now() + interval '1 day', now(), now(), now(), 1
		  FROM generate_series(1, 20000)`, f.tenant.String(), edge.String()); err != nil {
		t.Fatal(err)
	}
	from, to := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	start := time.Now()
	if jobs, _, err := repo.Window(f.ctx, f.tenant, nil, from, to); err != nil || len(jobs) != 20000 {
		t.Fatal(len(jobs), err)
	}
	const tries = 50
	step, stopped, wrong := time.Since(start)/tries, 0, map[string]int{}
	for i := range tries {
		ctx, cancel := context.WithTimeout(f.ctx, time.Duration(i+1)*step)
		_, _, err := repo.Window(ctx, f.tenant, nil, from, to)
		cancel()
		if err != nil {
			stopped++
		}
		if err != nil && !errors.Is(err, runlog.ErrTooSlow) {
			wrong[err.Error()]++
		}
	}
	if stopped == 0 || len(wrong) > 0 {
		t.Errorf("%d of %d reads stopped; other errors: %v", stopped, tries, wrong)
	}
}

// The driver reports a stopped query as query_canceled or as the context's
// own error; only a caller that went away is not "too slow".
func TestLookupError(t *testing.T) {
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	late, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	canceled := &pq.Error{Code: "57014"}
	for name, c := range map[string]struct {
		ctx  context.Context
		err  error
		slow bool
	}{
		"the database's own limit":           {context.Background(), canceled, true},
		"the deadline, told by the database": {late, canceled, true},
		"the deadline, told by the driver":   {late, context.DeadlineExceeded, true},
		"the deadline, told as closed":       {late, sql.ErrConnDone, true},
		"gone, told by the database":         {gone, canceled, false},
		"gone, told by the driver":           {gone, context.Canceled, false},
		"another database error":             {context.Background(), &pq.Error{Code: "42P01"}, false},
	} {
		wrapped := fmt.Errorf("read: %w", c.err)
		got := lookupError(c.ctx, wrapped)
		if errors.Is(got, runlog.ErrTooSlow) != c.slow || !errors.Is(got, c.err) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The same against the real driver, stopped in the middle of a statement.
func TestRunLog_LookupErrorOfAStoppedStatement_DB(t *testing.T) {
	db := openScanDB(t)
	for name, slow := range map[string]bool{"deadline": true, "gone": false} {
		ctx, cancel := context.WithCancel(context.Background())
		if slow {
			ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
		} else {
			time.AfterFunc(200*time.Millisecond, cancel)
		}
		_, err := db.ExecContext(ctx, `SELECT pg_sleep(20)`)
		if err == nil || errors.Is(lookupError(ctx, err), runlog.ErrTooSlow) != slow {
			t.Errorf("%s: %v", name, err)
		}
		cancel()
	}
}

// recordedJob is a finished job with a full run log of one host.
func recordedJob(t *testing.T, f *runTasksFixture, repo *RunLogRepository, run, sensor shared.ID, host string, addr netip.Addr, target string) shared.ID {
	t.Helper()
	cmd := f.command(t, f.tenant, run, &sensor, "completed", map[string]any{"scanner": "naabu", "targets": []string{target}})
	now := time.Now().UTC()
	if ok, err := repo.Save(f.ctx, runlog.Entry{TenantID: f.tenant, CommandID: cmd, ScanRunID: &run, SensorID: &sensor,
		SeenIP: netip.MustParseAddr("198.51.100.7"), CompletedAt: now, Log: runlog.Log{Tool: "naabu", Via: runlog.ViaDirect, HostsTotal: 1,
			Hosts: []runlog.Host{{Host: host, Addrs: []netip.Addr{addr}, Requests: 1, FirstAt: now, LastAt: now}}}}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	return cmd
}

// A name with more addresses in the inventory than a lookup reads: a job for one
// of them may have been for the name, whichever were read.
func TestRunLog_LookupOfANameWithManyAddresses_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := NewRunLogRepository(&DB{DB: f.db})
	edge := f.sensor(t, f.tenant, "edge")
	run := seedCounterRun(f.ctx, t, f.runs, f.tenant, f.scan)
	if _, err := f.db.ExecContext(f.ctx, `
		WITH n AS (INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, 'many.example.com', 'subdomain') RETURNING id),
		     a AS (INSERT INTO assets (tenant_id, name, asset_type)
		           SELECT $1, '10.0.' || g / 250 || '.' || g % 250, 'ip_address' FROM generate_series(1, $2::int) g RETURNING id)
		INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type)
		SELECT $1, n.id, a.id, 'resolves_to' FROM n, a`, f.tenant.String(), maxLookupAliases+1); err != nil {
		t.Fatal(err)
	}
	q := runlog.Query{Host: "many.example.com"}
	subjects, err := repo.lookupSubjects(f.ctx, f.tenant, []runlog.Query{q})
	if err != nil || len(subjects[0].Known) != maxLookupAliases {
		t.Fatal(len(subjects[0].Known), err)
	}
	// The one address that was not read.
	var left string
	if err := f.db.QueryRowContext(f.ctx, `SELECT name FROM assets WHERE tenant_id = $1 AND asset_type = 'ip_address' AND name <> ALL($2::text[])`,
		f.tenant.String(), pq.Array(subjects[0].Known)).Scan(&left); err != nil {
		t.Fatal(err)
	}
	recordedJob(t, f, repo, run.ID, edge, "192.0.2.1", netip.MustParseAddr("192.0.2.1"), left)
	got, err := apprunlog.NewService(repo, nil).Lookup(f.ctx, f.tenant, apprunlog.LookupInput{Subject: q.Host, IncludeFindingTasks: true, To: time.Now().Add(time.Minute)})
	if err != nil || got.Tasks != 1 || got.Unrecorded != 0 || got.Answer != apprunlog.AnswerNotRecorded {
		t.Errorf("%s, %d tasks, %d unrecorded, %v", got.Answer, got.Tasks, got.Unrecorded, err)
	}
}

// More jobs in the time span than a lookup holds: the newest are read, and an
// answer without a match is never no.
func TestRunLog_LookupOverManyJobs_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := NewRunLogRepository(&DB{DB: f.db})
	edge := f.sensor(t, f.tenant, "edge")
	run := seedCounterRun(f.ctx, t, f.runs, f.tenant, f.scan)
	jobs := make([]shared.ID, 4)
	for i := range jobs {
		jobs[i] = recordedJob(t, f, repo, run.ID, edge, "192.0.2.1", netip.MustParseAddr("192.0.2.1"), "192.0.2.1")
		if _, err := f.db.ExecContext(f.ctx, `UPDATE commands SET created_at = now() - $3 * interval '1 minute', acknowledged_at = now() - $3 * interval '1 minute' WHERE tenant_id = $1 AND id = $2`,
			f.tenant.String(), jobs[i].String(), i+1); err != nil {
			t.Fatal(err)
		}
	}
	svc, to := apprunlog.NewService(repo, nil), time.Now().Add(time.Minute)
	for limit, c := range map[int]struct {
		read int
		want string
	}{4: {4, apprunlog.AnswerNo}, 3: {3, apprunlog.AnswerNotRecorded}} {
		repo.windowJobs = limit
		read, more, err := repo.Window(f.ctx, f.tenant, nil, to.Add(-time.Hour), to)
		if err != nil || len(read) != c.read || more != (limit < len(jobs)) {
			t.Fatalf("limit %d: %d jobs, more %v, %v", limit, len(read), more, err)
		}
		for i, j := range read {
			if j.ID != jobs[i] {
				t.Errorf("limit %d: job %d is not the next newest", limit, i)
			}
		}
		for subject, want := range map[string]string{"192.0.2.200": c.want, "192.0.2.1": apprunlog.AnswerYes} {
			got, err := svc.Lookup(f.ctx, f.tenant, apprunlog.LookupInput{Subject: subject, IncludeFindingTasks: true, To: to})
			if err != nil || got.Answer != want || got.Incomplete != (limit < len(jobs)) {
				t.Errorf("limit %d, %s: %s, incomplete %v, %v; want %s", limit, subject, got.Answer, got.Incomplete, err, want)
			}
		}
	}
}
