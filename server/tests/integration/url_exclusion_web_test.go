package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scanrun"
	scopesvc "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const urlHost = "app.urlweb.example.com"

func quickScan(t *testing.T, db *sql.DB, tenant shared.ID, tool string, targets ...string) (string, error) {
	t.Helper()
	svc := exclusionScanService(db, guardedCommands(db, scopeService(db)))
	out, err := svc.QuickScan(context.Background(), scansvc.QuickScanInput{TenantID: tenant.String(), ScannerName: tool, Targets: targets})
	if err != nil {
		return "", err
	}
	return out.ScanRunID, nil
}

func runWarnings(t *testing.T, db *sql.DB, runID string) string {
	t.Helper()
	var raw []byte
	if err := db.QueryRowContext(context.Background(), `SELECT context FROM scan_runs WHERE id = $1`, runID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var rc struct {
		Warnings []string `json:"dispatch_warnings"`
	}
	if err := json.Unmarshal(raw, &rc); err != nil {
		t.Fatal(err)
	}
	return strings.Join(rc.Warnings, "\n")
}

// The job of a web tool carries the paths of the URL exclusions on its hosts.
func TestURLExclusions_WebToolsKeepOutOfThePath(t *testing.T) {
	db := openLifecycleDB(t)
	for _, tool := range []string{"nuclei", "katana"} {
		t.Run(tool, func(t *testing.T) {
			tenant := seedLifecycleTenant(context.Background(), t, db)
			seedApprovedExclusion(t, db, tenant, "url", "https://"+urlHost+"/admin/*")
			seedApprovedExclusion(t, db, tenant, "url", "*://*.urlweb.example.com/reports/2026")
			seedApprovedExclusion(t, db, tenant, "url", "https://elsewhere.example.net/private/*")
			run, err := quickScan(t, db, tenant, tool, "https://"+urlHost, "https://other.example.org")
			if err != nil {
				t.Fatal(err)
			}
			jobs := commandPayloads(t, db, tenant, "scan")
			carried := 0
			for _, p := range jobs {
				if !slices.Contains(payloadTargets(p), "https://"+urlHost) {
					continue
				}
				carried++
				if got := webDenyPaths(p); !slices.Equal(got, []string{"/admin", "/reports/2026"}) {
					t.Errorf("deny_paths = %q, want /admin and /reports/2026", got)
				}
			}
			if carried != 1 {
				t.Fatalf("%d of %d jobs hold the host, want 1", carried, len(jobs))
			}
			// The run says that the paths are not requested on the other host.
			if w := runWarnings(t, db, run); !strings.Contains(w, "/admin (exclusion https://"+urlHost+"/admin/*)") {
				t.Errorf("run notes %q do not name the path and its exclusion", w)
			}
		})
	}
}

// A tool that can leave the site it was given is not given a host of which one
// site is excluded; a port scan keeps the host, and other hosts are unchanged.
func TestURLExclusions_WholeSite(t *testing.T) {
	db := openLifecycleDB(t)
	for _, c := range []struct {
		name, tool, pattern string
		targets, want       []string
	}{
		{"https only", "nuclei", "https://" + urlHost + "/*", []string{urlHost, "http://" + urlHost, "keep.example.org"}, []string{"keep.example.org"}},
		{"crawler", "katana", "https://" + urlHost + "/*.pdf", []string{"https://" + urlHost + "/shop", "http://" + urlHost, "https://keep.example.org"}, []string{"https://keep.example.org"}},
		{"probe, http", "httpx", "https://" + urlHost + "/*", []string{"http://" + urlHost, "keep.example.org"}, []string{"keep.example.org"}},
		{"probe, https", "httpx", "https://" + urlHost + ":8443", []string{"https://" + urlHost, "keep.example.org"}, []string{"keep.example.org"}},
		{"another host", "httpx", "https://elsewhere.example.net", []string{urlHost, "http://" + urlHost + ":8080"}, []string{urlHost, "http://" + urlHost + ":8080"}},
		{"both schemes", "nuclei", "*://" + urlHost + "/*", []string{urlHost, "keep.example.org"}, []string{"keep.example.org"}},
		{"its port", "nuclei", "https://" + urlHost + "/*", []string{urlHost + ":443", urlHost + ":8443", "keep.example.org"}, []string{"keep.example.org"}},
		{"a written port", "nuclei", "https://" + urlHost + ":8443/*", []string{urlHost, urlHost + ":8443", "keep.example.org"}, []string{"keep.example.org"}},
		{"port scan", "naabu", "*://" + urlHost + "/*", []string{urlHost}, []string{urlHost}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant := seedLifecycleTenant(context.Background(), t, db)
			seedApprovedExclusion(t, db, tenant, "url", c.pattern)
			run, err := quickScan(t, db, tenant, c.tool, c.targets...)
			if err != nil {
				t.Fatal(err)
			}
			var sent []string
			for _, p := range commandPayloads(t, db, tenant, "scan") {
				sent = append(sent, payloadTargets(p)...)
			}
			slices.Sort(sent)
			slices.Sort(c.want)
			if !slices.Equal(sent, c.want) {
				t.Fatalf("sent %q, want %q", sent, c.want)
			}
			// The run names the exclusion for every target it left out.
			left := runExcluded(t, db, run)
			if len(left) != len(c.targets)-len(c.want) {
				t.Errorf("the run lists %+v", left)
			}
			for _, e := range left {
				if len(e.Rules) != 1 || e.Rules[0].Pattern != c.pattern {
					t.Errorf("%s: rules %+v, want %s", e.Target, e.Rules, c.pattern)
				}
			}
		})
	}
	t.Run("a pattern without a fixed start", func(t *testing.T) {
		tenant := seedLifecycleTenant(context.Background(), t, db)
		seedApprovedExclusion(t, db, tenant, "url", "https://"+urlHost+"/*.pdf")
		run, err := quickScan(t, db, tenant, "nuclei", "https://"+urlHost, "https://keep.example.org")
		if err != nil {
			t.Fatal(err)
		}
		if got := payloadTargets(commandPayloads(t, db, tenant, "scan")[0]); !slices.Equal(got, []string{"https://keep.example.org"}) {
			t.Fatalf("sent %q", got)
		}
		if w := runWarnings(t, db, run); !strings.Contains(w, "https://"+urlHost+"/*.pdf") || !strings.Contains(w, "for example https://"+urlHost+"/files/*") {
			t.Fatalf("the run does not say why and what to write instead: %q", w)
		}
		if _, err := quickScan(t, db, tenant, "nuclei", "https://"+urlHost); err == nil || !strings.Contains(err.Error(), "for example https://"+urlHost+"/files/*") {
			t.Fatalf("a scan of only this site does not say what to write instead: %v", err)
		}
	})
	tenant := seedLifecycleTenant(context.Background(), t, db)
	seedApprovedExclusion(t, db, tenant, "url", "*://"+urlHost+"/*")
	if _, err := quickScan(t, db, tenant, "nuclei", urlHost); err == nil || len(commandPayloads(t, db, tenant, "scan")) != 0 {
		t.Fatalf("a scan of one excluded site: err %v, %d job(s)", err, len(commandPayloads(t, db, tenant, "scan")))
	}
}

// A note and a refusal have readers nobody checked: they give the reason, not
// the exclusion of the other site.
func TestURLExclusions_OtherSiteIsNotNamed(t *testing.T) {
	db := openLifecycleDB(t)
	tenant := seedLifecycleTenant(context.Background(), t, db)
	const excluded = "https://" + urlHost + ":9443"
	seedApprovedExclusion(t, db, tenant, "url", excluded+"/*")
	run, err := quickScan(t, db, tenant, "katana", "http://"+urlHost, "https://keep.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if w := runWarnings(t, db, run); strings.Contains(w, ":9443") || !strings.Contains(w, "part of the host is excluded") {
		t.Errorf("run notes: %q", w)
	}
	for _, tool := range []string{"katana", "httpx"} {
		cmd := newScanCommand(t, tenant, map[string]any{"scanner": tool, "targets": []string{"http://" + urlHost}})
		if err := guardedCommands(db, scopeService(db)).Create(context.Background(), cmd); err == nil || strings.Contains(err.Error(), ":9443") {
			t.Errorf("%s: a job that names the site: %v", tool, err)
		}
	}
}

func newScanCommand(t *testing.T, tenant shared.ID, payload map[string]any) *commanddom.Command {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := commanddom.NewCommand(tenant, commanddom.CommandTypeScan, commanddom.CommandPriorityNormal, raw)
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}

// A host with an excluded path stays in an HTTP probe, which then follows no
// redirect, for an exclusion of kind URL and of kind Path. The run says so.
func TestURLExclusions_ProbeFollowsNoRedirect(t *testing.T) {
	db := openLifecycleDB(t)
	follows := func(p map[string]any) any {
		cfg, _ := p["config"].(map[string]any)
		return cfg["follow_redirects"]
	}
	for name, seed := range map[string]func(shared.ID){
		"url":                 func(tn shared.ID) { seedApprovedExclusion(t, db, tn, "url", "https://"+urlHost+"/admin") },
		"url of another port": func(tn shared.ID) { seedApprovedExclusion(t, db, tn, "url", "http://"+urlHost+":8080/logout") },
		"no fixed start":      func(tn shared.ID) { seedApprovedExclusion(t, db, tn, "url", "https://"+urlHost+"/*.pdf") },
		"path":                func(tn shared.ID) { seedPathExclusion(t, db, tn, urlHost, "/admin") },
		"no excluded path":    func(tn shared.ID) { seedPathExclusion(t, db, tn, "elsewhere.example.net", "/admin") },
	} {
		t.Run(name, func(t *testing.T) {
			tenant := seedLifecycleTenant(context.Background(), t, db)
			seed(tenant)
			run, err := quickScan(t, db, tenant, "httpx", "http://"+urlHost)
			if err != nil {
				t.Fatal(err)
			}
			jobs := commandPayloads(t, db, tenant, "scan")
			if len(jobs) != 1 || !slices.Equal(payloadTargets(jobs[0]), []string{"http://" + urlHost}) {
				t.Fatalf("jobs %v", jobs)
			}
			held := name != "no excluded path"
			if got := follows(jobs[0]); held && got != false || !held && got != nil {
				t.Errorf("follow_redirects = %v", got)
			}
			if w := runWarnings(t, db, run); held != strings.Contains(w, "does not follow redirects") {
				t.Errorf("run notes: %q", w)
			}
		})
	}
	// A range is refused for a direct job when an exclusion is on an address in it.
	ranged := seedLifecycleTenant(context.Background(), t, db)
	seedApprovedExclusion(t, db, ranged, "url", "https://203.0.113.7/admin")
	for _, tool := range []string{"httpx", "webshot", "nuclei", "katana"} {
		cmd := newScanCommand(t, ranged, map[string]any{"scanner": tool, "targets": []string{"203.0.113.0/28"}})
		if err := guardedCommands(db, scopeService(db)).Create(context.Background(), cmd); err == nil {
			t.Errorf("%s: a range that holds an address with an excluded path is accepted", tool)
		}
	}
	// A tool without the setting: the run says it.
	shot := seedLifecycleTenant(context.Background(), t, db)
	seedPathExclusion(t, db, shot, urlHost, "/admin")
	if _, err := db.ExecContext(context.Background(), `INSERT INTO tools (tenant_id, name, display_name, install_method, is_builtin) VALUES ($1, 'webshot', 'Screenshots', 'binary', false)`, shot.String()); err != nil {
		t.Fatal(err)
	}
	run, err := quickScan(t, db, shot, "webshot", "http://"+urlHost)
	if err != nil {
		t.Fatal(err)
	}
	if w := runWarnings(t, db, run); !strings.Contains(w, "cannot be told not to follow redirects") {
		t.Errorf("run notes: %q", w)
	}
	// Whatever the scan or the caller asked for.
	tenant := seedLifecycleTenant(context.Background(), t, db)
	seedPathExclusion(t, db, tenant, urlHost, "/admin")
	cmd := newScanCommand(t, tenant, map[string]any{"scanner": "httpx", "targets": []string{urlHost},
		"config": map[string]any{"follow_redirects": true, "ports": "443"}, "params": map[string]any{"follow_redirects": "true"}})
	if err := guardedCommands(db, scopeService(db)).Create(context.Background(), cmd); err != nil {
		t.Fatal(err)
	}
	p := commandPayloads(t, db, tenant, "scan")[0]
	if params, _ := p["params"].(map[string]any); follows(p) != false || params["follow_redirects"] != nil || p["config"].(map[string]any)["ports"] != "443" {
		t.Errorf("payload %v", p)
	}
}

// Without a confined sensor only the template scan is refused, and it says
// which exclusion asks for one.
func TestURLExclusions_RefusalNamesTheExclusion(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	const pattern = "https://" + urlHost + "/admin/*"
	seedApprovedExclusion(t, db, tenant, "url", pattern)
	seedScopeTarget(t, db, tenant, "domain", "*.urlweb.example.com")
	workflow := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO scan_workflows (id, tenant_id, name, description, is_active) VALUES ($1, $2, 'url web', '', TRUE)`,
		workflow.String(), tenant.String()); err != nil {
		t.Fatal(err)
	}
	for i, tool := range []string{"katana", "nuclei"} {
		if _, err := db.ExecContext(ctx, `INSERT INTO scan_workflow_steps (id, scan_workflow_id, step_key, name, description, step_order, tool)
			VALUES ($1, $2, $3::text, $3::text, '', $4, $3::text)`, shared.NewID().String(), workflow.String(), tool, i+1); err != nil {
			t.Fatal(err)
		}
	}
	pg := &postgres.DB{DB: db}
	cmds := postgres.NewCommandRepository(pg)
	cmds.SetCreateGuard(scopesvc.NewWebJobGuard(scopeService(db), postgres.NewSensorRepository(pg)))
	gate := newTriggerServiceWith(db, scansvc.WithScopeExclusionFilter(scopeService(db)), scansvc.WithActScope(actScopeChecker(db)))
	svc := scanrun.NewService(
		postgres.NewScanWorkflowRepository(pg), postgres.NewScanWorkflowStepRepository(pg),
		postgres.NewScanRunRepository(pg), postgres.NewStepRunRepository(pg),
		postgres.NewSensorRepository(pg), cmds, nil, logger.New(logger.Config{Level: "error"}), scanrun.WithTargetGate(gate))
	if _, err := svc.TriggerPipeline(asCaller(ctx, datascope.Caller{UserID: shared.NewID().String(), IsAdmin: true}), scanrun.TriggerRunInput{
		TenantID: tenant.String(), TemplateID: workflow.String(), TriggerType: "api", Context: map[string]any{"targets": []any{"https://" + urlHost}},
	}); err != nil {
		t.Fatal(err)
	}
	jobs := commandPayloads(t, db, tenant, "scan")
	if len(jobs) != 1 || jobs[0]["scanner"] != "katana" || !slices.Equal(webDenyPaths(jobs[0]), []string{"/admin"}) {
		t.Fatalf("jobs %v, want the crawl with /admin denied and no template scan", jobs)
	}
	var code, message string
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(sr.error_code, ''), COALESCE(sr.error_message, '') FROM scan_run_steps sr
		JOIN scan_runs r ON r.id = sr.scan_run_id WHERE r.tenant_id = $1 AND sr.step_key = 'nuclei'`, tenant.String()).Scan(&code, &message); err != nil {
		t.Fatal(err)
	}
	if code != scanrundom.FailureNoConfinedSensor || !strings.Contains(message, pattern) || !strings.Contains(message, "leave the host out") {
		t.Fatalf("the refused step says %s: %q", code, message)
	}

	// With such a sensor the template scan is sent, with the path.
	seedConfinedSensor(t, db, tenant)
	if _, err := quickScan(t, db, tenant, "nuclei", "https://"+urlHost); err != nil {
		var de *shared.DomainError
		t.Fatalf("with a confined sensor: %v (%v)", err, errors.As(err, &de))
	}
}
