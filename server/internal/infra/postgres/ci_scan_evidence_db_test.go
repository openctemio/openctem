package postgres

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type evidenceRun struct {
	pipeline shared.ID
	number   string
	shared   bool
	fork     bool
	branch   string // "" is the default branch
	tools    string
	failed   []string
	carried  []string
	ago      time.Duration
}

type evidenceFixture struct {
	*branchOnlyFixture
	repo *CIRunRepository
}

func newEvidenceFixture(ctx context.Context, t *testing.T) *evidenceFixture {
	f := newBranchOnlyFixture(ctx, t)
	return &evidenceFixture{f, NewCIRunRepository(&DB{DB: f.db})}
}

func (f *evidenceFixture) pipeline(ctx context.Context, t *testing.T) shared.ID {
	t.Helper()
	p, _, err := f.repo.UpsertPipeline(ctx, &cirun.Pipeline{ID: shared.NewID(), TenantID: f.tenant, Provider: cirun.ProviderGitLab,
		Issuer: "https://gitlab.example.com", ExternalRepoID: shared.NewID().String(), WorkflowPath: ".gitlab-ci.yml",
		RepositoryAssetID: f.branchOnlyFixture.repo, RepositoryName: "gitlab.example.com/acme/x"}, false, cirun.PipelineCaps{})
	if err != nil {
		t.Fatal(err)
	}
	return p.ID
}

func (f *evidenceFixture) run(ctx context.Context, t *testing.T, r evidenceRun) shared.ID {
	t.Helper()
	id := shared.NewID()
	f.exec(ctx, t, `INSERT INTO ci_runs (id, tenant_id, provider, issuer, repository, repository_asset_id, pipeline_id, branch, event,
			fork, is_default_branch, aggregate, evidence_union, external_run_id, commit_sha, tools, failed_capabilities, carried_failed_capabilities,
			status, reports_count, created_at)
		VALUES ($1, $2, 'gitlab', 'https://gitlab.example.com', 'gitlab.example.com/acme/x', $3, $4, 'main', 'push', $5, $6, $7, $7, $8, 'abc1234',
			$9::jsonb, $10, $11, 'running', 1, NOW() - make_interval(secs => $12))`,
		id.String(), f.tenant.String(), f.branchOnlyFixture.repo.String(), r.pipeline.String(), r.fork, r.branch == "", r.shared, r.number, r.tools,
		pq.Array(append([]string{}, r.failed...)), pq.Array(append([]string{}, r.carried...)), r.ago.Seconds())
	return id
}

const (
	statedIaC   = `[{"name":"trivy","sources":["iac"],"stated":true}]`
	statedSCA   = `[{"name":"trivy","sources":["sca"],"stated":true}]`
	guessed     = `[{"name":"trivy","sources":["container"]}]`
	oldIaC      = `[{"name":"trivy","sources":["iac"]}]`
	bothStated  = `[{"name":"trivy","sources":["iac","sca"],"stated":true}]`
	partlySaid  = `[{"name":"trivy","sources":["container","iac"]}]`
	grypeUpload = `[{"name":"grype","sources":["container"]}]`
	sastOnly    = `[{"name":"opengrep","sources":["sast"],"stated":true}]`
)

// An expected scan: done, missing (fails), or not known (a note).
// The numbers are the scenarios of the change. Requires DATABASE_URL.
func TestExpectedScanGaps_WhatTheScanDid(t *testing.T) {
	ctx := context.Background()
	f := newEvidenceFixture(ctx, t)
	f.exec(ctx, t, `INSERT INTO tools (id, tenant_id, name, display_name, capabilities) VALUES ($1, $2, 'my-semgrep-suite', 'x', ARRAY['sast', 'sca'])`,
		shared.NewID().String(), f.tenant.String())
	missing, silent, notYet := cirun.ScanGapMissing, cirun.ScanGapNotStated, cirun.ScanGapNotSeenYet
	for _, c := range []struct {
		name   string
		expect cirun.Capability
		run    evidenceRun
		before []evidenceRun // other runs of the same pipeline number
		want   string        // state, "" when done
		tool   string
	}{
		{name: "S1 shared, IaC only", expect: "sca", run: evidenceRun{shared: true, tools: statedIaC}, want: missing},
		{name: "S2 shared, both", expect: "sca", run: evidenceRun{shared: true, tools: bothStated}},
		{name: "S3 an old runner", expect: "sca", run: evidenceRun{shared: true, tools: guessed}, want: silent, tool: "trivy"},
		{name: "S5 an uploaded file", expect: "sca", run: evidenceRun{shared: true, tools: grypeUpload}, want: silent, tool: "grype"},
		{name: "S6 a tool of one kind", expect: "secrets", run: evidenceRun{shared: true, tools: `[{"name":"gitleaks","sources":["external"]}]`}},
		{name: "S7 it failed", expect: "sca", run: evidenceRun{shared: true, tools: statedSCA, failed: []string{"sca"}}, want: missing},
		{name: "S11 separate, the other one later", expect: "sca", run: evidenceRun{tools: statedIaC}, want: notYet},
		{name: "S11 separate, the other one did it", expect: "sca", run: evidenceRun{tools: statedIaC}, before: []evidenceRun{{tools: statedSCA}}},
		{name: "S11 separate, the other one failed", expect: "sca", run: evidenceRun{tools: statedIaC},
			before: []evidenceRun{{tools: statedSCA, failed: []string{"sca"}}}, want: notYet},
		{name: "S11 a fork's run does not count", expect: "sca", run: evidenceRun{tools: statedIaC},
			before: []evidenceRun{{tools: statedSCA, fork: true}}, want: notYet},
		{name: "S11 another pipeline number does not count", expect: "sca", run: evidenceRun{tools: statedIaC},
			before: []evidenceRun{{tools: statedSCA, number: "another"}}, want: notYet},
		{name: "S12 separate, no tool can", expect: "sca", run: evidenceRun{tools: sastOnly}, want: missing},
		{name: "S13 shared, no tool can", expect: "sast", run: evidenceRun{shared: true, tools: statedIaC}, want: missing},
		{name: "S14 one of two reports did not say", expect: "sca", run: evidenceRun{shared: true, tools: partlySaid}, want: silent, tool: "trivy"},
		{name: "S18 before the mark", expect: "sca", run: evidenceRun{shared: true, tools: oldIaC}, want: missing},
		{name: "S20 an own tool of several kinds", expect: "sca",
			run: evidenceRun{shared: true, tools: `[{"name":"my-semgrep-suite","sources":["sast"]}]`}, want: silent, tool: "my-semgrep-suite"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.exec(ctx, t, `INSERT INTO ci_coverage_expectations (tenant_id, repository_asset_id, capabilities) VALUES ($1, $2, ARRAY[$3])
				ON CONFLICT (tenant_id, repository_asset_id) DO UPDATE SET capabilities = EXCLUDED.capabilities`,
				f.tenant.String(), f.branchOnlyFixture.repo.String(), string(c.expect))
			c.run.pipeline, c.run.number = f.pipeline(ctx, t), "4711"
			for _, b := range c.before {
				b.pipeline, b.ago = c.run.pipeline, time.Minute
				if b.number == "" {
					b.number = "4711"
				}
				f.run(ctx, t, b)
			}
			got, err := f.repo.ExpectedScanGaps(ctx, f.tenant, f.run(ctx, t, c.run))
			if err != nil {
				t.Fatal(err)
			}
			var want []cirun.ScanGap
			if c.want != "" {
				want = []cirun.ScanGap{{Capability: string(c.expect), State: c.want, Tool: c.tool}}
			}
			if !slices.Equal(got, want) {
				t.Errorf("gaps %+v, want %+v", got, want)
			}
		})
	}
}

// Coverage counts a scan that did it; one that did not say is not known.
func TestCoverageObservations_WhatTheScanDid(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		runs []evidenceRun // one pipeline
		want map[cirun.Capability]string
	}{
		{"S1 IaC only", []evidenceRun{{tools: statedIaC}}, map[cirun.Capability]string{"iac": "done"}},
		{"S3 did not say", []evidenceRun{{tools: guessed}}, map[cirun.Capability]string{"iac": "unknown", "sca": "unknown"}},
		{"S7 SCA failed", []evidenceRun{{tools: bothStated, failed: []string{"sca"}}}, map[cirun.Capability]string{"iac": "done"}},
		{"S7 SCA failed after a good one", []evidenceRun{{tools: bothStated, failed: []string{"sca"}}, {tools: statedSCA, ago: time.Hour}},
			map[cirun.Capability]string{"iac": "done", "sca": "done"}},
		{"S18 before the mark", []evidenceRun{{tools: oldIaC}}, map[cirun.Capability]string{"iac": "done"}},
		{"S19 separate runs, nothing did SCA", []evidenceRun{{tools: statedIaC}, {tools: sastOnly, ago: time.Minute}},
			map[cirun.Capability]string{"iac": "done", "sast": "done"}},
		{"S21 the next run says it", []evidenceRun{{tools: statedIaC}, {tools: guessed, ago: time.Hour}}, map[cirun.Capability]string{"iac": "done"}},
		{"another branch", []evidenceRun{{tools: bothStated, branch: "dev"}}, map[cirun.Capability]string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newEvidenceFixture(ctx, t)
			p := f.pipeline(ctx, t)
			for _, r := range c.runs {
				r.pipeline = p
				f.run(ctx, t, r)
			}
			obs, err := f.repo.CoverageObservations(ctx, f.tenant, time.Now().Add(-24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			got := map[cirun.Capability]string{}
			for _, o := range obs {
				if got[o.Capability] != "done" {
					got[o.Capability] = map[bool]string{true: "unknown", false: "done"}[o.Unknown]
				}
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Errorf("%s: %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

// A sensor's scan counts by the header of its report.
func TestCoverageObservations_SensorScan(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ name, tool, header, want string }{
		{"S15 the task's capability", "trivy", `{"metadata":{"extensions":{"io.openctem":{"capability":"iac.misconfig@1"}}}}`, "iac done"},
		{"S15 the tool's one technique", "trivy", `{"tool":{"techniques":["iac"]},"metadata":{}}`, "iac done"},
		{"S15 a capability of another kind", "trivy", `{"metadata":{"extensions":{"io.openctem":{"capability":"container.image@1"}}}}`, ""},
		{"S16 nothing said", "trivy", `{"tool":{"name":"trivy"},"metadata":{}}`, "iac unknown,sca unknown"},
		{"S16 two techniques", "trivy", `{"tool":{"techniques":["iac","sca"]}}`, "iac unknown,sca unknown"},
		{"a tool of one kind", "gitleaks", `{}`, "secrets done"},
		{"S17 a tool nobody here knows", "acme-of-another-organization", `{}`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newEvidenceFixture(ctx, t)
			f.exec(ctx, t, `INSERT INTO tools (id, tenant_id, name, display_name, capabilities) VALUES ($1, $2, $3, 'x', ARRAY['sca'])
				ON CONFLICT DO NOTHING`, shared.NewID().String(), seedTestTenant(ctx, t, f.db).String(), "acme-of-another-organization")
			sensor, cmd := shared.NewID(), shared.NewID()
			f.exec(ctx, t, `INSERT INTO sensors (id, tenant_id, name, api_key_hash, api_key_prefix, status) VALUES ($1, $2, $3, $4, 'p', 'active')`,
				sensor.String(), f.tenant.String(), "ev-"+sensor.String()[:8], "h-"+sensor.String())
			f.exec(ctx, t, `INSERT INTO commands (id, tenant_id, sensor_id, type, status, payload) VALUES ($1, $2, $3, 'scan', 'completed', '{}')`,
				cmd.String(), f.tenant.String(), sensor.String())
			f.exec(ctx, t, `INSERT INTO ingest_reports (id, tenant_id, sensor_id, report_id, command_id, state, media_type, header_digest, header,
					tool_name, touched_asset_ids, expires_at, committed_at)
				VALUES ($1, $2, $3, $4, $5, 'completed', 'application/vnd.ctis+json', 'd', $6::jsonb, $7, ARRAY[$8::uuid], NOW(), NOW())`,
				shared.NewID().String(), f.tenant.String(), sensor.String(), shared.NewID().String(), cmd.String(), c.header, c.tool, f.branchOnlyFixture.repo.String())
			obs, err := f.repo.CoverageObservations(ctx, f.tenant, time.Now().Add(-24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, o := range obs {
				got = append(got, string(o.Capability)+map[bool]string{true: " unknown", false: " done"}[o.Unknown])
			}
			slices.Sort(got)
			if s := strings.Join(got, ","); s != c.want {
				t.Errorf("got %q, want %q", s, c.want)
			}
		})
	}
}

// The label read from a stored header names the source ingest files the
// findings under, for every technique and capability of ingest's tables; one
// ingest does not know states nothing.
func TestReportLabel_SameTablesAsIngest(t *testing.T) {
	ctx := context.Background()
	f := newEvidenceFixture(ctx, t)
	check := func(name string, header map[string]any, want string) {
		t.Helper()
		raw, err := json.Marshal(header)
		if err != nil {
			t.Fatal(err)
		}
		var label string
		//nolint:gosec // G202: reportLabelSQL is a fixed SQL fragment
		if err := f.db.QueryRowContext(ctx, `SELECT `+reportLabelSQL("h.header", "'trivy'")+` FROM (SELECT $1::jsonb AS header) h`, string(raw)).Scan(&label); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got cirun.ToolLabel
		if err := json.Unmarshal([]byte(label), &got); err != nil {
			t.Fatal(err)
		}
		if got.Stated != (want != "") || strings.Join(got.Sources, ",") != want {
			t.Errorf("%s: stated %v sources %v, want %q", name, got.Stated, got.Sources, want)
		}
	}
	technique := func(names ...string) map[string]any { return map[string]any{"techniques": names} }
	capability := func(ref string) map[string]any {
		return map[string]any{"extensions": map[string]any{"io.openctem": map[string]any{"capability": ref}}}
	}
	for name, src := range ingest.TechniqueSources() {
		check(name, map[string]any{"tool": technique(name)}, src)
	}
	for id, src := range ingest.CapabilitySources() {
		check(id, map[string]any{"metadata": capability(id + "@1"), "tool": technique("manual")}, src)
	}
	check("unknown technique", map[string]any{"tool": technique("crystal")}, "")
	check("two techniques", map[string]any{"tool": technique("iac", "sca")}, "")
	check("unknown capability", map[string]any{"metadata": capability("acme.scan@1")}, "")
	check("unknown capability, known technique", map[string]any{"metadata": capability("acme.scan@1"), "tool": technique("iac")}, "iac")
}

// A carried failure goes away only with a report that did that scan.
func TestClearCarriedCapabilities_WhatTheReportDid(t *testing.T) {
	ctx := context.Background()
	f := newEvidenceFixture(ctx, t)
	for _, c := range []struct {
		name  string
		label string
		want  []string
	}{
		{"S8 only IaC ran again", `{"name":"trivy","sources":["iac"],"stated":true}`, []string{"sca", "secrets"}},
		{"S9 SCA ran again", `{"name":"trivy","sources":["sca"],"stated":true}`, []string{"secrets"}},
		{"S10 an uploaded file did not say", `{"name":"trivy","sources":["container"]}`, []string{"sca", "secrets"}},
		{"a tool of one kind", `{"name":"gitleaks"}`, []string{"sca"}},
		{"a tool nobody knows", `{"name":"who"}`, []string{"sca", "secrets"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var label cirun.ToolLabel
			if err := json.Unmarshal([]byte(c.label), &label); err != nil {
				t.Fatal(err)
			}
			id := f.run(ctx, t, evidenceRun{pipeline: f.pipeline(ctx, t), number: "1", shared: true, tools: `[]`, carried: []string{"sca", "secrets"}})
			if err := f.repo.ClearCarriedCapabilities(ctx, shared.NewID(), id, label); err != nil { // another organization changes nothing
				t.Fatal(err)
			}
			if err := f.repo.ClearCarriedCapabilities(ctx, f.tenant, id, label); err != nil {
				t.Fatal(err)
			}
			run, err := f.repo.GetRun(ctx, f.tenant, id)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(run.CarriedFailedCapabilities, c.want) {
				t.Errorf("carried %v, want %v", run.CarriedFailedCapabilities, c.want)
			}
		})
	}
}
