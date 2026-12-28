package postgres

// Many questions answered together equal the same questions asked one by one,
// for random jobs: names, addresses, networks, ranges, wildcards and parent
// domains, recorded or not, running, lost or given back.

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	apprunlog "github.com/openctemio/openctem/server/internal/app/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func pickOne(r *rand.Rand, of ...string) string { return of[r.IntN(len(of))] }

func randomName(r *rand.Rand) string {
	return pickOne(r, "", "a.", "b.", "a.b.") + pickOne(r, "one.example.com", "two.example.com", "example.org")
}

func randomAddr(r *rand.Rand) string { return fmt.Sprintf("192.0.2.%d", r.IntN(12)) }

func randomTarget(r *rand.Rand) string {
	switch r.IntN(9) {
	case 0:
		return pickOne(r, "example.com", "example.org", "*.one.example.com", "*.example.com.")
	case 1:
		return pickOne(r, "192.0.2.0/30", "192.0.2.8/29", "198.51.100.0/24")
	case 2:
		return pickOne(r, "192.0.2.1-3", "192.0.2.4-192.0.2.6", "bad host")
	case 3:
		return "https://" + randomName(r) + ":8443/x"
	case 4, 5:
		return randomAddr(r)
	}
	return randomName(r)
}

// seedRandomRunLogs adds jobs of the last ten days before end and what the
// inventory knows of their names.
func seedRandomRunLogs(t *testing.T, f *runTasksFixture, repo *RunLogRepository, r *rand.Rand, end time.Time, jobs int) {
	t.Helper()
	exec := func(q string, args ...any) {
		if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	edge := f.sensor(t, f.tenant, "edge")
	for range 6 {
		name, addr := pickOne(r, "a.", "b.", "a.b.")+pickOne(r, "one", "two")+".example.com", randomAddr(r)
		exec(`WITH n AS (INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, $2, 'subdomain') ON CONFLICT DO NOTHING RETURNING id),
		           a AS (INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, $3, 'ip_address') ON CONFLICT DO NOTHING RETURNING id)
		      INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type)
		      SELECT $1, n.id, a.id, 'resolves_to' FROM n, a`, f.tenant.String(), name, addr)
	}
	// Two proxy endpoints: one with a verified exit address, one without.
	pool, endpoints := shared.NewID(), []uuid.UUID{uuid.New(), uuid.New()}
	proxied := r.IntN(2) == 0
	// Half of the organizations record every job in full, so that a question can be
	// answered no although jobs ran in its window.
	full := r.IntN(2) == 0
	if proxied {
		exec(`INSERT INTO proxy_pools (id, tenant_id, name) VALUES ($1, $2, 'pool')`, pool.String(), f.tenant.String())
		for i, e := range endpoints {
			exec(`INSERT INTO proxy_endpoints (id, tenant_id, pool_id, scheme, host, port) VALUES ($1, $2, $3, 'http', $4, 3128)`,
				e.String(), f.tenant.String(), pool.String(), fmt.Sprintf("proxy%d.example.net", i))
		}
		exec(`INSERT INTO proxy_endpoint_exits (tenant_id, pool_id, endpoint_id, address) VALUES ($1, $2, $3, '198.51.100.9')`,
			f.tenant.String(), pool.String(), endpoints[0].String())
	}
	for range jobs {
		created := end.Add(-time.Duration(r.IntN(240*60)) * time.Minute)
		took := created.Add(time.Duration(r.IntN(60)) * time.Minute)
		ended := took.Add(time.Duration(r.IntN(180)) * time.Minute)
		targets := []string{}
		for range r.IntN(4) {
			targets = append(targets, randomTarget(r))
		}
		payload, _ := json.Marshal(map[string]any{"scanner": pickOne(r, "naabu", "nuclei", "nuclei", "subfinder"), "targets": targets})
		id, status, epoch := shared.NewID(), pickOne(r, "completed", "completed", "completed", "completed", "failed", "running", "pending"), r.IntN(20)/18+1
		if full {
			status, epoch = "completed", 1
		}
		var ack, done any = took, ended
		switch {
		case status == "pending":
			ack, done, epoch = nil, nil, epoch-1
		case status == "running", !full && r.IntN(10) == 0:
			done = nil
		}
		exec(`INSERT INTO commands (id, tenant_id, sensor_id, type, status, payload, created_at, expires_at, acknowledged_at, started_at, completed_at, lease_epoch)
			VALUES ($1, $2, $3, 'scan', $4, $5, $6, $6::timestamptz + interval '30 days', $7, $7, $8, $9)`,
			id.String(), f.tenant.String(), edge.String(), status, payload, created, ack, done, epoch)
		if status != "completed" || done == nil || !full && r.IntN(8) == 0 {
			continue
		}
		e := runlog.Entry{TenantID: f.tenant, CommandID: id, SensorID: &edge, StartedAt: &took, CompletedAt: ended, AboutFinding: r.IntN(10) == 0,
			Log: runlog.Log{Tool: "nuclei", Via: pickOne(r, runlog.ViaDirect, runlog.ViaDirect, runlog.ViaShared), HostsTotal: 1}}
		if proxied && r.IntN(3) == 0 {
			e.Log.Via, e.Log.Endpoints = runlog.ViaProxy, endpoints[r.IntN(2):]
			exec(`INSERT INTO proxy_command_egress (command_id, lease_epoch, tenant_id, sensor_id, pool_id, pool_revision, applies_to, endpoint_ids)
				VALUES ($1, 1, $2, $3, $4, 1, 'all', ARRAY[$5, $6]::uuid[])`, id.String(), f.tenant.String(), edge.String(), pool.String(),
				endpoints[0].String(), endpoints[1].String())
		}
		switch {
		case full && e.Log.Via == runlog.ViaProxy:
			e.Log.Endpoints = endpoints[:1] // the one with a known exit address
		case full:
			e.Log.Via = runlog.ViaDirect
		}
		if e.Log.Via == runlog.ViaDirect {
			e.SeenIP = netip.MustParseAddr(pickOne(r, "198.51.100.7", "198.51.100.8", randomAddr(r)))
		}
		h := runlog.Host{Host: randomName(r), Requests: int64(r.IntN(100)), FirstAt: took, LastAt: ended}
		if r.IntN(6) > 0 {
			h.Addrs = []netip.Addr{netip.MustParseAddr(randomAddr(r))}
		}
		e.Log.Hosts = []runlog.Host{h}
		if full {
			seen := map[string]bool{h.Host: true}
			for _, t := range targets {
				if h.Host = runlog.NormalizeHost(t); h.Host != "" && !seen[h.Host] {
					seen[h.Host], h.Addrs = true, []netip.Addr{netip.MustParseAddr(randomAddr(r))}
					e.Log.Hosts = append(e.Log.Hosts, h)
				}
			}
			e.Log.HostsTotal = len(e.Log.Hosts)
		}
		if ok, err := repo.Save(f.ctx, e); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
}

func randomQuestions(r *rand.Rand, end time.Time, n int, findings bool) []apprunlog.LookupInput {
	out := make([]apprunlog.LookupInput, n)
	for i := range out {
		to := end.Add(-time.Duration(r.IntN(240*60)) * time.Minute)
		out[i] = apprunlog.LookupInput{To: to, From: to.Add(-time.Duration(1+r.IntN(300)) * time.Minute), IncludeFindingTasks: findings}
		if out[i].Subject = randomName(r); r.IntN(2) == 0 {
			out[i].Subject = pickOne(r, randomAddr(r), randomAddr(r), "198.51.100.7", "198.51.100.9", "203.0.113.1")
		}
	}
	return out
}

func TestRunLog_ManyQuestionsEqualSingleOnes_DB(t *testing.T) {
	answers, throughProxy, noWithTasks := map[string]int{}, 0, 0
	for seed := range uint64(6) {
		f := newRunTasksFixture(t)
		repo := NewRunLogRepository(&DB{DB: f.db})
		r, end := rand.New(rand.NewPCG(seed, 679)), time.Now().UTC().Truncate(time.Second)
		seedRandomRunLogs(t, f, repo, r, end, 25+int(seed)*15)
		svc := apprunlog.NewService(repo, nil)
		qs := randomQuestions(r, end, 120, seed%3 != 0)
		many, err := svc.LookupMany(f.ctx, f.tenant, qs)
		if err != nil {
			t.Fatal(err)
		}
		for i, q := range qs {
			one, err := svc.Lookup(f.ctx, f.tenant, q)
			if err != nil {
				t.Fatal(err)
			}
			answers[one.Answer]++
			if one.Answer == apprunlog.AnswerNo && one.Tasks > 0 {
				noWithTasks++
			}
			if len(one.Matches) > 0 && one.Matches[0].Kind == runlog.MatchSource && one.Matches[0].Task.Via == runlog.ViaProxy {
				throughProxy++
			}
			// Only how many matches are listed differs; the first is the same.
			got := many[i]
			if len(got.Matches) > 0 && len(one.Matches) > 0 {
				one.Matches, got.Matches = one.Matches[:1], got.Matches[:1]
			}
			// A job that still runs ends "now", which is later for the second read.
			for _, m := range [][]runlog.Match{one.Matches, got.Matches} {
				if len(m) > 0 && m[0].JobStatus != "" {
					m[0].LastAt = time.Time{}
				}
			}
			if !reflect.DeepEqual(one, got) {
				t.Errorf("seed %d, %s from %s to %s:\n one %+v\nmany %+v", seed, q.Subject, q.From, q.To, one, got)
			}
		}
	}
	for _, a := range []string{apprunlog.AnswerYes, apprunlog.AnswerLikely, apprunlog.AnswerNo, apprunlog.AnswerNotRecorded} {
		if answers[a] < 5 {
			t.Errorf("only %d questions were answered %s: %v", answers[a], a, answers)
		}
	}
	if noWithTasks < 5 {
		t.Errorf("only %d questions were answered no although jobs ran", noWithTasks)
	}
	if throughProxy == 0 {
		t.Error("no question found a scan by the address of its proxy")
	}
	t.Log(answers, throughProxy, noWithTasks)
}

// Hosts of one task with one address and one time: every read shows them in the
// same order, by name.
func TestRunLog_LookupOrdersEqualHosts_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := NewRunLogRepository(&DB{DB: f.db})
	edge, run := f.sensor(t, f.tenant, "edge"), seedCounterRun(f.ctx, t, f.runs, f.tenant, f.scan)
	cmd, at := f.command(t, f.tenant, run.ID, &edge, "completed", map[string]any{"scanner": "nuclei"}), time.Now().UTC().Truncate(time.Second)
	addr := netip.MustParseAddr("192.0.2.5")
	e := runlog.Entry{TenantID: f.tenant, CommandID: cmd, SensorID: &edge, CompletedAt: at, Log: runlog.Log{Tool: "nuclei", Via: runlog.ViaDirect, HostsTotal: 3}}
	for _, h := range []string{"c.example.com", "a.example.com", "b.example.com"} {
		e.Log.Hosts = append(e.Log.Hosts, runlog.Host{Host: h, Addrs: []netip.Addr{addr}, Requests: 1, FirstAt: at, LastAt: at})
	}
	if ok, err := repo.Save(f.ctx, e); err != nil || !ok {
		t.Fatal(ok, err)
	}
	for _, limit := range []int{1, 3} {
		q := runlog.Query{Addr: addr, From: at.Add(-time.Hour), To: at.Add(time.Hour), IncludeFindingTasks: true, Limit: limit}
		found, err := repo.Lookup(f.ctx, f.tenant, nil, []runlog.Query{q})
		if err != nil || len(found[0].Matches) != limit || found[0].Total != 3 {
			t.Fatalf("limit %d: %+v, %v", limit, found, err)
		}
		for i, want := range []string{"a.example.com", "b.example.com", "c.example.com"}[:limit] {
			if got := found[0].Matches[i].Host; got != want {
				t.Errorf("limit %d, match %d: %s, want %s", limit, i, got, want)
			}
		}
	}
}
