package routes

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/bountyprogram"
	"github.com/openctemio/openctem/server/internal/app/commandlog"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	runlogapp "github.com/openctemio/openctem/server/internal/app/runlog"
	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	scanrunapp "github.com/openctemio/openctem/server/internal/app/scanrun"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// runNamesFixture serves the scan and run reads to the data-scope harness's
// people: memberA sees asset A only, the owner and memberFull see A and B.
type runNamesFixture struct {
	*dsHarness
	names  *atomic.Int64 // statements of the name filter
	filter *handler.ReaderNames
	auth   Middleware
}

func newRunNamesFixture(t *testing.T) *runNamesFixture {
	h := newDSHarness(t)
	f := &runNamesFixture{dsHarness: h, names: &atomic.Int64{}}
	db, log := &postgres.DB{DB: h.db}, logger.NewNop()
	conn, err := pq.NewConnector(testdb.URL())
	if err != nil {
		t.Fatal(err)
	}
	counted := sql.OpenDB(countingConnector{Connector: conn, n: f.names})
	t.Cleanup(func() { _ = counted.Close() })
	// The harness has no API keys: here a request with X-Test-Key is a key of
	// its user, and never an administrator itself.
	keys := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx), APIKey: middleware.ReadsOnOwnScope(ctx)}
	}, log)
	tenants := postgres.NewTenantRepository(db)
	keys.SetAdminLookup(func(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
		m, err := tenants.GetMembership(ctx, userID, tenantID)
		return err == nil && (m.IsOwner() || m.IsAdmin()), err
	})
	auth := Middleware(func(next http.Handler) http.Handler {
		return h.dsAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Test-Key") != "" {
				ctx := context.WithValue(r.Context(), middleware.APIKeyIDKey, r.Header.Get("X-Test-Key"))
				r = r.WithContext(context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderAPIKey))
			}
			next.ServeHTTP(w, r)
		}))
	})
	names := handler.NewReaderNames(keys, postgres.NewDataScopeRepository(&postgres.DB{DB: counted}))

	f.filter, f.auth = names, auth

	runs := scanrunapp.NewService(postgres.NewScanWorkflowRepository(db), nil, postgres.NewScanRunRepository(db),
		postgres.NewStepRunRepository(db), nil, postgres.NewCommandRepository(db), nil, log)
	wh := handler.NewScanWorkflowHandler(runs, validator.New(), log)
	wh.SetFindingScope(h.enforcer)
	wh.SetReaderNames(names)
	wh.SetRunEvents(postgres.NewCommandEventRepository(db))
	wh.SetRunLog(runlogapp.NewService(postgres.NewRunLogRepository(db), nil))
	wh.SetTaskLogs(commandlog.NewService(postgres.NewCommandLogRepository(db)))
	wh.SetScopeSnapshots(postgres.NewScopeSnapshotRepository(db))
	programs := bountyprogram.NewService(postgres.NewBountyProgramRepository(db), keys, log)
	programs.SetOwnerCheck(middleware.IsOwner)
	wh.SetRunPrograms(programs)
	wh.SetUserNames(postgres.NewUserRepository(db))
	registerScanWorkflowRoutes(h.router, wh, auth, nil, nil)

	scans := scanapp.NewService(postgres.NewScanRepository(db), nil, postgres.NewAssetGroupRepository(db), postgres.NewScanRunRepository(db),
		nil, nil, nil, nil, nil, nil, nil, log)
	sh := handler.NewScanHandler(scans, nil, nil, validator.New(), log)
	sh.SetReaderNames(names)
	h.router.Group("/api/v1/names-test/scans", func(r Router) {
		r.GET("/", sh.ListScans)
		r.GET("/{id}", sh.GetScan)
		r.GET("/{id}/export", sh.ExportConfig)
		r.GET("/{id}/runs", sh.ListScanRuns)
		r.GET("/{id}/runs/latest", sh.GetLatestScanRun)
		r.GET("/{id}/runs/{runId}", sh.GetScanRun)
	}, buildTokenTenantMiddlewares(auth, nil)...)
	return f
}

// seed stores a scan of the owner over targets and a finished run of it with
// one task per target, a log line, and the run's skipped, uncovered and
// excluded targets, all naming the targets.
func (f *runNamesFixture) seedRun(creator shared.ID, targets ...string) (scan, run, task string) {
	f.t.Helper()
	tid := f.tenant.String()
	scan, run, task = shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	wf := shared.NewID().String()
	skipped := []map[string]any{{"reason": "not_resolving", "tone": "info", "count": len(targets), "targets": targets}}
	uncovered, excluded := []map[string]any{}, []map[string]any{}
	for _, x := range targets {
		uncovered = append(uncovered, map[string]any{"target": x, "reason": "r"})
		excluded = append(excluded, map[string]any{"target": x})
	}
	rc, _ := json.Marshal(map[string]any{"resolved_target_count": len(targets), "skipped_targets": skipped, "uncovered_targets": uncovered,
		"excluded_targets": excluded, "excluded_target_count": len(targets), "dispatch_warnings": []string{"warning about " + strings.Join(targets, ", ")},
		"target_expansion": []map[string]any{{"selector": "*.example.com", "kind": "wildcard", "matched": len(targets), "sample": targets}}})
	payload, _ := json.Marshal(map[string]any{"scan_run_id": run, "targets": targets, "scanner": "httpx"})
	result, _ := json.Marshal(map[string]any{"metadata": map[string]any{"coverage_gaps": []map[string]any{{"host": targets[len(targets)-1], "reason": "breaker_open"}}, "coverage_gaps_total": 1}})
	f.exec(`INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, targets, created_by) VALUES ($1::uuid, $2, 'scan ' || $1::text, 'single', 'httpx', $3, $4)`, scan, tid, pq.Array(targets), creator.String())
	f.exec(`INSERT INTO scan_workflows (id, tenant_id, name) VALUES ($1::uuid, $2, 'wf ' || $1::text)`, wf, tid)
	f.exec(`INSERT INTO scan_runs (id, tenant_id, scan_workflow_id, scan_id, status, trigger_type, triggered_by, error_message, context) VALUES ($1, $2, $3, $4, 'failed', 'manual', $5, $6, $7::jsonb)`,
		run, tid, wf, scan, f.owner.String(), "could not reach "+targets[len(targets)-1], string(rc))
	f.exec(`INSERT INTO commands (id, tenant_id, type, status, payload, result, error_message) VALUES ($1, $2, 'scan', 'failed', $3::jsonb, $4::jsonb, $5)`, task, tid, string(payload), string(result), "no answer from "+targets[len(targets)-1])
	lines, _ := json.Marshal([]map[string]any{{"ts": time.Now().UTC(), "level": "info", "msg": "probing " + targets[len(targets)-1]}})
	f.exec(`INSERT INTO command_logs (tenant_id, command_id, seq, lines, line_count) VALUES ($1, $2, 0, $3::jsonb, 1)`, tid, task, string(lines))
	f.exec(`UPDATE scans SET last_run_id = $2 WHERE id = $1`, scan, run)
	f.exec(`INSERT INTO command_events (tenant_id, command_id, run_id, event, message) VALUES ($1, $2, $3, 'failed', $4)`, tid, task, run, "no answer from "+targets[len(targets)-1])
	f.exec(`INSERT INTO scan_run_logs (tenant_id, command_id, scan_run_id, tool, egress_via, hosts_total, completed_at) VALUES ($1, $2, $3, 'httpx', 'direct', $4, now())`, tid, task, run, len(targets))
	for _, x := range targets {
		f.exec(`INSERT INTO scan_run_log_hosts (tenant_id, command_id, host, requests, first_at, last_at) VALUES ($1, $2, $3, 4, now(), now())`, tid, task, x)
	}
	return scan, run, task
}

func (f *runNamesFixture) get(u shared.ID, admin bool, path string) string {
	f.t.Helper()
	code, body := f.do(u, admin, http.MethodGet, path, nil)
	if code != http.StatusOK {
		f.t.Fatalf("GET %s = %d %.300s", path, code, body)
	}
	return body
}

func runNamesPaths(scan, run, task string) map[string]string {
	s, r := "/api/v1/names-test/scans", "/api/v1/scan-runs"
	return map[string]string{
		"scan list": s, "scan page": s + "/" + scan, "scan export": s + "/" + scan + "/export",
		"scan's own runs": s + "/" + scan + "/runs", "scan's latest run": s + "/" + scan + "/runs/latest", "scan's run": s + "/" + scan + "/runs/" + run,
		"run list": r, "run page": r + "/" + run, "run tasks": r + "/" + run + "/tasks", "run log": r + "/" + run + "/log",
		"task log": r + "/" + run + "/tasks/" + task + "/logs", "run timeline": r + "/" + run + "/events",
	}
}

// Every scan and run read names, to a reader with a limited data scope, only
// what the inventory shows them, and says how many names it left out. Readers
// without a limit see everything, and cost no query of the filter.
func TestScanRunNames_FollowTheReadersDataScope_DB(t *testing.T) {
	f := newRunNamesFixture(t)
	mine, other := dsMarkerAssetA, dsMarkerAssetB
	scan, run, task := f.seedRun(f.owner, mine, other)

	for name, path := range runNamesPaths(scan, run, task) {
		t.Run("limited reader: "+name, func(t *testing.T) {
			body := f.get(f.memberA, false, path)
			if strings.Contains(body, other) {
				t.Fatalf("names %s: %.600s", other, body)
			}
			// A list of runs drops the names and keeps the numbers.
			if name != "run list" && name != "scan's own runs" && name != "task log" && name != "run timeline" && name != "run tasks" && !strings.Contains(body, mine) {
				t.Errorf("does not name %s any more: %.600s", mine, body)
			}
		})
		for who, admin := range map[shared.ID]bool{f.owner: true, f.memberFull: false} {
			t.Run(fmt.Sprintf("unlimited reader (admin %v): %s", admin, name), func(t *testing.T) {
				f.names.Store(0)
				body := f.get(who, admin, path)
				if !strings.Contains(body, other) {
					t.Errorf("does not name %s: %.600s", other, body)
				}
				if n := f.names.Load(); n != 0 {
					t.Errorf("%d queries of the name filter, want none", n)
				}
				if strings.Contains(body, "names_hidden") {
					t.Errorf("an unlimited reader is told of hidden names: %.300s", body)
				}
			})
		}
	}

	var page struct {
		NamesHidden int  `json:"names_hidden"`
		TextHidden  bool `json:"text_hidden"`
		Dispatch    struct {
			Resolved int `json:"resolved_targets"`
			Skipped  []struct {
				Count   int      `json:"count"`
				Targets []string `json:"targets"`
			} `json:"skipped"`
		} `json:"dispatch"`
	}
	if err := json.Unmarshal([]byte(f.get(f.memberA, false, "/api/v1/scan-runs/"+run)), &page); err != nil {
		t.Fatal(err)
	}
	// The asset outside and the wildcard, each once however often a run names it.
	if page.NamesHidden != 2 || !page.TextHidden || page.Dispatch.Resolved != 2 || len(page.Dispatch.Skipped) != 1 ||
		page.Dispatch.Skipped[0].Count != 2 || len(page.Dispatch.Skipped[0].Targets) != 1 {
		t.Errorf("run page = %+v: want the counts, one name, and the number of hidden names", page)
	}
	if body := f.get(f.memberA, false, "/api/v1/scan-runs/"+run+"/tasks/"+task+"/logs"); !strings.Contains(body, `"closed_reason":"targets_outside_scope"`) {
		t.Errorf("task log does not say why it is closed: %s", body)
	}
}

// The free text of a run opens when every target of it is in the reader's
// scope, and a person sees what they typed into their own scan.
func TestScanRunNames_TextOpensWhenAllTargetsAreInScope_DB(t *testing.T) {
	f := newRunNamesFixture(t)
	_, run, task := f.seedRun(f.owner, "https://"+dsMarkerAssetA+"/login", dsMarkerAssetA)
	if body := f.get(f.memberA, false, "/api/v1/scan-runs/"+run+"/tasks/"+task+"/logs"); !strings.Contains(body, "probing") || strings.Contains(body, "closed_reason") {
		t.Errorf("task log of an in-scope run: %s", body)
	}
	// A wildcard is not an asset: a run started from one keeps its text closed.
	if body := f.get(f.memberA, false, "/api/v1/scan-runs/"+run); !strings.Contains(body, "text_hidden") || strings.Contains(body, "*.example.com") {
		t.Errorf("run page of a wildcard scan: %.600s", body)
	}
	f.exec(`UPDATE scan_runs SET context = context - 'target_expansion' WHERE id = $1`, run)
	if body := f.get(f.memberA, false, "/api/v1/scan-runs/"+run+"/events"); !strings.Contains(body, "no answer from") {
		t.Errorf("timeline of an in-scope run: %s", body)
	}
	if body := f.get(f.memberA, false, "/api/v1/scan-runs/"+run); !strings.Contains(body, "could not reach") || strings.Contains(body, "text_hidden") {
		t.Errorf("run page of an in-scope run: %.600s", body)
	}
	own, _, _ := f.seedRun(f.memberA, "typed.example.org")
	if body := f.get(f.memberA, false, "/api/v1/names-test/scans/"+own); !strings.Contains(body, "typed.example.org") {
		t.Errorf("the creator's own typed target is hidden: %.600s", body)
	}
}

// An API key reads like its person: complete for a key of an owner or of
// somebody with full data access, limited for a key of a limited member.
func TestScanRunNames_APIKeyIsItsPerson_DB(t *testing.T) {
	f := newRunNamesFixture(t)
	scan, run, _ := f.seedRun(f.owner, dsMarkerAssetA, dsMarkerAssetB)
	for name, tc := range map[string]struct {
		user shared.ID
		all  bool
	}{"owner": {f.owner, true}, "full data access": {f.memberFull, true}, "limited member": {f.memberA, false}, "nobody": {shared.ID{}, false}} {
		for _, path := range []string{"/api/v1/names-test/scans/" + scan + "/export", "/api/v1/scan-runs/" + run} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody)
			req.Header.Set("X-Test-User", tc.user.String())
			req.Header.Set("X-Test-Key", "1")
			rec := httptest.NewRecorder()
			f.router.Handler().ServeHTTP(rec, req)
			if got := strings.Contains(rec.Body.String(), dsMarkerAssetB); rec.Code != http.StatusOK || got != tc.all {
				t.Errorf("key of the %s, %s = %d, names every target: %v, want %v", name, path, rec.Code, got, tc.all)
			}
			// The export of a key that belongs to nobody says what is missing.
			if name == "nobody" && strings.HasSuffix(path, "/export") && !strings.Contains(rec.Body.String(), `"targets_hidden": 2`) {
				t.Errorf("export of a key without a person: %.400s", rec.Body.String())
			}
		}
	}
}

// "Was this us?" answers a limited reader only for hosts in their scope.
func TestScanRunLookup_LimitedReader_DB(t *testing.T) {
	f := newRunNamesFixture(t)
	f.seedRun(f.owner, dsMarkerAssetA, dsMarkerAssetB)
	if body := f.get(f.memberA, false, "/api/v1/scan-runs/lookup?q="+dsMarkerAssetA); !strings.Contains(body, `"answer":"yes"`) {
		t.Errorf("host in scope: %s", body)
	}
	for _, q := range []string{dsMarkerAssetB, "never-scanned.example.org", "192.0.2.7"} {
		body := f.get(f.memberA, false, "/api/v1/scan-runs/lookup?q="+q)
		if !strings.Contains(body, `"answer":"not_recorded"`) || !strings.Contains(body, `"limited":true`) || !strings.Contains(body, `"matches":[]`) {
			t.Errorf("%s: %s, want the same answer for every host outside the scope", q, body)
		}
	}
	// An address in scope answers, without the name of a host outside it.
	address := shared.NewID().String()
	f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, '192.0.2.50', 'ip_address', 'public', 'high')`, address, f.tenant.String())
	f.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, f.memberA.String(), f.tenant.String(), address)
	f.exec(`UPDATE scan_run_log_hosts SET addrs = '{192.0.2.50}' WHERE tenant_id = $1`, f.tenant.String())
	if body := f.get(f.memberA, false, "/api/v1/scan-runs/lookup?q=192.0.2.50"); !strings.Contains(body, `"answer":"yes"`) || strings.Contains(body, dsMarkerAssetB) {
		t.Errorf("address in scope: %s", body)
	}
	if body := f.get(f.owner, true, "/api/v1/scan-runs/lookup?q="+dsMarkerAssetB); !strings.Contains(body, `"answer":"yes"`) {
		t.Errorf("owner: %s", body)
	}
}

// One check per page, whatever the number of rows and targets.
func TestScanRunNames_OneQueryPerPage_DB(t *testing.T) {
	f := newRunNamesFixture(t)
	var scan, run, task string
	for i := range 20 {
		targets := []string{dsMarkerAssetA}
		for j := 1; j < 200; j++ {
			targets = append(targets, fmt.Sprintf("h%d-%d.example.net", i, j))
		}
		scan, run, task = f.seedRun(f.owner, targets...)
	}
	want := map[string]int64{"run list": 0, "scan's own runs": 0, "run timeline": 2, "task log": 2, "run page": 2, "run tasks": 2}
	for name, path := range runNamesPaths(scan, run, task) {
		if strings.HasSuffix(path, "/scans") || name == "run list" {
			path += "?per_page=20"
		}
		max, ok := want[name]
		if !ok {
			max = 1
		}
		f.names.Store(0)
		start := time.Now()
		body := f.get(f.memberA, false, path)
		if n := f.names.Load(); n > max {
			t.Errorf("%s: %d queries of the name filter, want at most %d", name, n, max)
		} else {
			t.Logf("%-20s %d queries, %s, %d bytes", name, n, time.Since(start).Round(time.Millisecond), len(body))
		}
		if strings.Contains(body, ".example.net") {
			t.Errorf("%s names a target outside the scope", name)
		}
	}
}
