package integration

// Guard: a step of a workflow OpenCTEM ships asks a sensor only for what a
// sensor can report. A job that requires a capability no sensor reports is
// never claimed, and its run waits until the deadline.

import (
	"context"
	"slices"
	"testing"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// sensorReports is what a sensor reports for each tool it ships: the
// capabilities the tool's descriptor implements (tool.yaml in
// openctemio/sensor) and the older names its scanner lists. A tool that is
// not here runs on no shipped sensor.
var sensorReports = map[string][]string{
	"subfinder":   {"discover.subdomains", "recon", "subdomain"},
	"dnsx":        {"resolve.dns", "recon", "dns"},
	"naabu":       {"scan.ports", "discover.hosts", "recon", "portscan"},
	"httpx":       {"probe.http", "monitor.web_content", "recon", "http", "tech_detect"},
	"katana":      {"crawl.web", "recon", "crawler", "url_discovery"},
	"webshot":     {"capture.screenshot", "recon"},
	"webguess":    {"enumerate.web_paths", "recon"},
	"svcdetect":   {"detect.services", "recon"},
	"rdap":        {"lookup.rdap", "recon"},
	"asn":         {"lookup.asn", "recon"},
	"nuclei":      {"vuln.templates", "dast", "vulnerability_scanning"},
	"trivy":       {"sca.deps", "container.image", "iac.misconfig", "sbom.generate", "vulnerability", "sca"},
	"betterleaks": {"secrets.code", "secret_detection"},
	"semgrep":     {"sast.code", "sast"},
	"opengrep":    {"sast.code", "sast"},
	"codeql":      {"sast.code", "sast"},
}

func TestShippedWorkflows_AskOnlyForWhatASensorReports(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	ctx := context.Background()
	rows, err := db.QueryContext(ctx, `SELECT id FROM scan_workflows WHERE is_system_template AND is_active ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	repo := postgres.NewScanWorkflowRepository(&postgres.DB{DB: db})
	checked := map[string]bool{}
	for _, id := range ids {
		wf, err := repo.GetWithSteps(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range wf.Steps {
			tools := []string{step.Tool}
			if step.Tool == "" {
				st, err := stage.ForCapabilities(step.Capabilities)
				if err != nil {
					// Nothing implements it: the run skips the step.
					if len(step.Capabilities) != 1 || !stage.IsPlanned(stage.Key(step.Capabilities[0])) {
						t.Errorf("%s / %s: %v runs on no tool and is not a planned capability", wf.Name, step.StepKey, step.Capabilities)
					}
					continue
				}
				tools = st.Tools()
			}
			runnable := false
			for _, name := range tools {
				reports, ships := sensorReports[name]
				if !ships {
					continue // NO_SENSOR_FOR_TOOL: skipped
				}
				runnable = true
				p, err := scanapp.StepCommandPayload(&scanrun.Run{ID: shared.NewID(), Context: map[string]any{}}, step, name, "sr", nil)
				if err != nil {
					t.Fatalf("%s / %s on %s: %v", wf.Name, step.StepKey, name, err)
				}
				required, _ := p["required_capabilities"].([]string)
				for _, c := range required {
					checked[c] = true
					if !slices.Contains(reports, c) {
						t.Errorf("%s / %s: the job for %s requires %q, which no sensor reports (%v)", wf.Name, step.StepKey, name, c, reports)
					}
				}
			}
			if !runnable {
				t.Logf("%s / %s: no shipped sensor has %v, the run skips it", wf.Name, step.StepKey, tools)
			}
		}
	}
	if !checked["vuln.templates"] || !checked["resolve.dns"] {
		t.Fatalf("the shipped workflows were not read: checked %v", checked)
	}
}
