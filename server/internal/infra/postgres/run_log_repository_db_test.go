package postgres

// Scan run log storage against the real SQL: a task is stored once (a
// replayed complete stores nothing), proxy endpoint ids the platform did not
// hand the task are dropped, a run read and a lookup see only the caller's
// organization, a lookup by address matches a target address and the source
// address, the window bounds it, and tasks about a finding are left out
// unless the caller may read them.

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestRunLog_SaveReadLookup_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := NewRunLogRepository(&DB{DB: f.db})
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
	repo := NewRunLogRepository(&DB{DB: f.db})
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

	window := runlog.CoverageQuery{From: now.Add(-time.Hour), To: now.Add(time.Hour)}
	count := func(tenant shared.ID, q runlog.CoverageQuery) map[string]runlog.ToolCoverage {
		t.Helper()
		got, err := repo.Coverage(f.ctx, tenant, q)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]runlog.ToolCoverage{}
		for _, c := range got {
			out[c.Tool] = c
		}
		return out
	}
	byAddr := window
	byAddr.Addr = true
	byRun := runlog.CoverageQuery{RunID: &run.ID}
	for name, c := range map[string]struct {
		q    runlog.CoverageQuery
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
	for _, q := range []runlog.CoverageQuery{window, byAddr, byRun} {
		if got := count(shared.NewID(), q); len(got) != 0 {
			t.Errorf("another organization sees %+v", got)
		}
	}
	// Nothing before they started; after they ended only the running one.
	if got := count(f.tenant, runlog.CoverageQuery{From: now.Add(-3 * time.Hour), To: now.Add(-2 * time.Hour)}); len(got) != 0 {
		t.Errorf("before the tasks: %+v", got)
	}
	if got := count(f.tenant, runlog.CoverageQuery{From: now.Add(2 * time.Hour), To: now.Add(3 * time.Hour)}); got["nuclei"].Tasks != 1 {
		t.Errorf("after the tasks: %+v", got)
	}
}
