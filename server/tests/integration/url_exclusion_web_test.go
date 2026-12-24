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

// A whole excluded site is left out for its scheme and port only, for the
// tools that open sites; a port scan keeps the host.
func TestURLExclusions_WholeSite(t *testing.T) {
	db := openLifecycleDB(t)
	for _, c := range []struct {
		name, tool, pattern string
		targets, want       []string
	}{
		{"https only", "nuclei", "https://" + urlHost + "/*", []string{urlHost}, []string{"http://" + urlHost}},
		{"crawler", "katana", "https://" + urlHost + "/*.pdf", []string{"https://" + urlHost + "/shop", "http://" + urlHost, "https://keep.example.org"}, []string{"http://" + urlHost, "https://keep.example.org"}},
		{"probe", "httpx", "https://" + urlHost + "/*", []string{urlHost}, []string{"http://" + urlHost}},
		{"both schemes", "nuclei", "*://" + urlHost + "/*", []string{urlHost, "keep.example.org"}, []string{"keep.example.org"}},
		{"its port", "nuclei", "https://" + urlHost + "/*", []string{urlHost + ":443", urlHost + ":8443"}, []string{urlHost + ":8443"}},
		{"a written port", "nuclei", "https://" + urlHost + ":8443/*", []string{urlHost, urlHost + ":8443"}, []string{urlHost}},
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
			if w := runWarnings(t, db, run); (c.tool != "naabu") != strings.Contains(w, c.pattern) && len(c.targets) > 0 {
				t.Errorf("run notes: %q", w)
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
