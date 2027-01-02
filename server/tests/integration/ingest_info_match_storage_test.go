package integration

// Storing the info matches of a template scanner
// (docs/architecture/exposure-taxonomy.md, "When a match cannot be stored"):
// every match of a report ends as an exposure, as a finding, or in a report
// that runs again. The receipt says where each one went.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/exposurebridge"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// faultyExposures fails the store of chosen events and counts the events it
// was asked to look up.
type faultyExposures struct {
	*postgres.ExposureRepository
	lookups atomic.Int32
	// refuse names the titles Create refuses for good.
	refuse map[string]bool
	// downAt: from this lookup on (1 is the first) every call fails as a
	// lost connection; 0 never.
	downAt atomic.Int32
}

func (f *faultyExposures) down() bool {
	at := f.downAt.Load()
	return at > 0 && f.lookups.Load() >= at
}

func (f *faultyExposures) GetByFingerprint(ctx context.Context, tenantID shared.ID, fp string) (*exposure.ExposureEvent, error) {
	f.lookups.Add(1)
	if f.down() {
		return nil, &pq.Error{Code: "08006", Message: "connection failure"}
	}
	return f.ExposureRepository.GetByFingerprint(ctx, tenantID, fp)
}

func (f *faultyExposures) Create(ctx context.Context, ev *exposure.ExposureEvent) error {
	if f.down() {
		return &pq.Error{Code: "08006", Message: "connection failure"}
	}
	if f.refuse[ev.Title()] {
		// The same value fails every time.
		return &pq.Error{Code: "22021", Message: "invalid byte sequence for encoding \"UTF8\""}
	}
	return f.ExposureRepository.Create(ctx, ev)
}

type infoMatchRig struct {
	*v2Rig
	store *faultyExposures
}

func newInfoMatchRig(t *testing.T, repos *v2RigRepos, more func(*ingest.Service, *postgres.DB)) *infoMatchRig {
	t.Helper()
	g := &infoMatchRig{}
	g.v2Rig = newV2RigRepos(t, ingest.DefaultBlindingGuard(), repos, func(svc *ingest.Service, db *postgres.DB) {
		g.store = &faultyExposures{ExposureRepository: postgres.NewExposureRepository(db), refuse: map[string]bool{}}
		svc.SetTemplateMatchProjector(exposurebridge.NewBridge(g.store, postgres.NewExposureStateHistoryRepository(db), logger.NewNop()))
		svc.SetStepInfoRecorder(postgres.NewScanHopRepository(db))
		if more != nil {
			more(svc, db)
		}
	})
	return g
}

const infoMatchOrigin = "https://www.matches.example.com"

// infoMatchJob is a command of a scan step and the report of its run.
type infoMatchJob struct {
	tn      v2Tenant
	command shared.ID
	step    shared.ID
	report  string
	// meta is the report's own: a report that runs again is the same bytes.
	meta ctis.ReportMetadata
}

func (g *infoMatchRig) job(tn v2Tenant) infoMatchJob {
	g.t.Helper()
	j := infoMatchJob{tn: tn, command: shared.NewID(), step: shared.NewID(), report: shared.NewID().String(),
		meta: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC().Truncate(time.Second)}}
	exec := func(q string, args ...any) {
		g.t.Helper()
		if _, err := g.db.ExecContext(g.t.Context(), q, args...); err != nil {
			g.t.Fatalf("seed: %v", err)
		}
	}
	tenant, wf, wfStep, run := tn.tenant.String(), shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	g.t.Cleanup(func() {
		_, _ = g.db.ExecContext(context.Background(), `DELETE FROM scan_runs WHERE tenant_id = $1`, tenant)
		_, _ = g.db.ExecContext(context.Background(), `DELETE FROM scan_workflows WHERE tenant_id = $1`, tenant)
	})
	exec(`INSERT INTO scan_workflows (id, tenant_id, name) VALUES ($1, $2, $3)`, wf, tenant, "wf "+wf)
	exec(`INSERT INTO scan_workflow_steps (id, scan_workflow_id, step_key, name, step_order, capabilities)
		VALUES ($1, $2, 'checks', 'checks', 1, ARRAY['vulnerability'])`, wfStep, wf)
	exec(`INSERT INTO scan_runs (id, scan_workflow_id, tenant_id, trigger_type, status) VALUES ($1, $2, $3, 'manual', 'running')`, run, wf, tenant)
	exec(`INSERT INTO scan_run_steps (id, scan_run_id, step_id, step_key, step_order, status) VALUES ($1, $2, $3, 'checks', 1, 'completed')`,
		j.step.String(), run, wfStep)
	payload, _ := json.Marshal(map[string]any{"scanner": "nuclei", "targets": []string{infoMatchOrigin}})
	exec(`INSERT INTO commands (id, tenant_id, sensor_id, type, status, payload, scan_run_step_id)
		VALUES ($1, $2, $3, 'scan', 'completed', $4, $5)`, j.command.String(), tenant, tn.sensor.String(), string(payload), j.step.String())
	return j
}

func infoMatch(rule, title string) ctis.Finding {
	return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: title, Severity: ctis.SeverityInfo, RuleID: rule,
		AssetRef: "o", Tags: []string{"panel"}, Web: &ctis.WebLocation{URL: infoMatchOrigin + "/"}}
}

func infoMatches(n int) []ctis.Finding {
	out := make([]ctis.Finding, n)
	for i := range out {
		out[i] = infoMatch(fmt.Sprintf("example-panel-%04d", i), fmt.Sprintf("Example panel %04d", i))
	}
	return out
}

func infoMatchSite() ctis.Asset {
	return ctis.Asset{ID: "o", Type: ctis.AssetTypeWebOrigin, Value: infoMatchOrigin}
}

// send ingests one report of the job as its sensor.
func (g *infoMatchRig) send(j infoMatchJob, findings ...ctis.Finding) (*ingest.Output, error) {
	g.t.Helper()
	return g.sendAssets(j, []ctis.Asset{infoMatchSite()}, findings)
}

func (g *infoMatchRig) sendAssets(j infoMatchJob, assets []ctis.Asset, findings []ctis.Finding) (*ingest.Output, error) {
	g.t.Helper()
	tid, cmd, step := j.tn.tenant, j.command, j.step
	agt := &sensor.Sensor{ID: j.tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}
	rep := &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nuclei"},
		Metadata: j.meta,
		Assets:   assets,
		// The ingest changes the report it is given.
		Findings: append([]ctis.Finding(nil), findings...)}
	// A report that runs again does so in the same queue job.
	return g.svc.Ingest(ingest.WithQueueJob(context.Background(), j.report), agt, ingest.Input{Report: rep, ReportID: j.report,
		Options: ingest.Options{Binding: ingest.Binding{Kind: ingest.BindingCommand, CommandID: &cmd, StepRunID: &step,
			Targets: []string{infoMatchOrigin}, Tool: "nuclei"}}})
}

func (g *infoMatchRig) one(q string, id shared.ID) int {
	g.t.Helper()
	var n int
	if err := g.db.QueryRowContext(g.t.Context(), q, id.String()).Scan(&n); err != nil {
		g.t.Fatal(err)
	}
	return n
}

func (g *infoMatchRig) exposures(tn v2Tenant) int {
	g.t.Helper()
	return g.one(`SELECT count(*) FROM exposure_events WHERE tenant_id = $1`, tn.tenant)
}

func (g *infoMatchRig) stepCount(j infoMatchJob) int {
	g.t.Helper()
	return g.one(`SELECT info_observations FROM scan_run_steps WHERE id = $1`, j.step)
}

// A match the store refuses for good stays a finding; the others become
// exposures, and the counts say which is which.
func TestInfoMatchStorage_RefusedMatchStaysAFinding(t *testing.T) {
	g := newInfoMatchRig(t, nil, nil)
	tn := g.newTenant("nuclei")
	j := g.job(tn)
	g.store.refuse["Example panel 0001"] = true

	out, err := g.send(j, infoMatches(3)...)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if got := g.exposures(tn); got != 2 {
		t.Errorf("exposures = %d, want 2", got)
	}
	if got := g.countFindings(tn, ""); got != 1 {
		t.Errorf("findings = %d, want the refused match", got)
	}
	if got := out.Outcomes[ingestreceipt.OutcomeExposure]; got != 2 {
		t.Errorf("exposure outcome = %d, want 2", got)
	}
	if got := g.stepCount(j); got != 2 {
		t.Errorf("step info count = %d, want 2", got)
	}
	if n, received := g.receiptsOf(tn); n != 1 || received != 3 {
		t.Errorf("receipts: %d receiving %d, want 1 receiving 3", n, received)
	}
}

// A match no exposure can be built from is a finding or a counted refusal,
// never absent. Its title is one control character: a valid report, but
// nothing is left of the name once it is cleaned.
func TestInfoMatchStorage_UnnamedMatchIsAccountedFor(t *testing.T) {
	g := newInfoMatchRig(t, nil, nil)
	tn := g.newTenant("nuclei")
	j := g.job(tn)

	out, err := g.send(j, infoMatch("", "\x01"), infoMatch("example-panel", "Example panel"))
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if got := g.exposures(tn); got != 1 {
		t.Errorf("exposures = %d, want 1", got)
	}
	if got := out.Outcomes[ingestreceipt.OutcomeExposure]; got != 1 {
		t.Errorf("exposure outcome = %d, want 1", got)
	}
	if got := g.countFindings(tn, "") + len(out.FailedFindings); got != 1 {
		t.Errorf("findings stored or refused = %d, want the unnamed match", got)
	}
	if n, received := g.receiptsOf(tn); n != 1 || received != 2 {
		t.Errorf("receipts: %d receiving %d, want 1 receiving 2", n, received)
	}
}

// The database goes away at the first match. The report stops there and
// runs again: one attempt, no finding, no receipt, no count.
func TestInfoMatchStorage_DatabaseAwayRunsTheReportAgain(t *testing.T) {
	g := newInfoMatchRig(t, nil, nil)
	tn := g.newTenant("nuclei")
	j := g.job(tn)
	g.store.downAt.Store(1)

	_, err := g.send(j, infoMatches(5000)...)
	if !errors.Is(err, ingest.ErrRetryLater) {
		t.Errorf("want ErrRetryLater, got %v", err)
	}
	if got := g.store.lookups.Load(); got != 1 {
		t.Errorf("store attempts = %d, want 1", got)
	}
	if got := g.countFindings(tn, ""); got != 0 {
		t.Errorf("findings = %d, want 0", got)
	}
	if n, _ := g.receiptsOf(tn); n != 0 {
		t.Errorf("receipts = %d, want 0", n)
	}
	if got := g.stepCount(j); got != 0 {
		t.Errorf("step info count = %d, want 0", got)
	}
}
