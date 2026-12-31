package integration

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/scanrun"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The server marks a report left behind as failed and stops before it tells
// the step that waits for it. The run does not wait for its deadline: the
// repair of stalled runs finds it and starts the step. While the report is
// open the run waits for it and is left alone
// (docs/specs/lost-report-on-its-run.md, R2).
func TestStrandedReport_RunGoesOnWithoutTheWakeUp(t *testing.T) {
	db := setupTestDB(t)
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	const idle = 10 * time.Minute
	r := newStreamRun(t, db, nil)
	pg := &postgres.DB{DB: db}
	runs, reports := postgres.NewScanRunRepository(pg), postgres.NewIngestReportRepository(pg)
	// Without streaming, a step starts once the one before it is done.
	r.svc = scanrun.NewService(postgres.NewScanWorkflowRepository(pg), postgres.NewScanWorkflowStepRepository(pg),
		runs, postgres.NewStepRunRepository(pg), nil, postgres.NewCommandRepository(pg),
		acceptingStepValidator{}, logger.New(logger.Config{Level: "error"}),
		scanrun.WithHopStore(r.hops), scanrun.WithTargetGate(streamGate{}), scanrun.WithToolRepo(postgres.NewToolRepository(pg)))

	// The first step ended an hour ago; the report of its first task is queued
	// with a dead job.
	for _, q := range []string{
		`UPDATE scan_runs SET started_at = now() - interval '2 hours', created_at = now() - interval '2 hours' WHERE id = $1`,
		`UPDATE scan_run_steps SET created_at = now() - interval '2 hours' WHERE scan_run_id = $1`,
		`UPDATE scan_run_steps SET status = 'completed', started_at = now() - interval '2 hours', completed_at = now() - interval '1 hour'
			WHERE scan_run_id = $1 AND step_key = 'dns'`,
		`UPDATE commands SET status = 'completed', completed_at = now() - interval '1 hour'
			WHERE scan_run_step_id IN (SELECT id FROM scan_run_steps WHERE scan_run_id = $1)`,
	} {
		sqlExec(t, db, q, r.run.String())
	}
	id := shared.NewID()
	sqlExec(t, db, `INSERT INTO ingest_reports (id, tenant_id, sensor_id, report_id, command_id, state, media_type, header_digest, expires_at, committed_at, segment_count, updated_at)
		SELECT $1, c.tenant_id, c.sensor_id, gen_random_uuid(), c.id, 'queued', 'application/json', 'd', now(), now() - interval '1 hour', 1, now() - interval '1 hour'
		FROM commands c WHERE c.id = $2`, id.String(), r.tasks[0].String())
	sqlExec(t, db, `INSERT INTO ingest_jobs (id, tenant_id, sensor_id, report_id, payload, payload_sha, status, attempts, protocol, ingest_report_id, segment_seq, content_digest, media_type)
		SELECT gen_random_uuid(), tenant_id, sensor_id, id::text, 'sealed', decode(md5(id::text), 'hex'), 'dead', 5, 2, id, 0, 'd', 'application/json'
		FROM ingest_reports WHERE id = $1`, id.String())

	stalled := func() bool {
		t.Helper()
		found, err := runs.StalledRuns(ctx, time.Now().Add(-2*time.Minute), 10000)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(found, func(s scanrundom.StalledRun) bool { return s.RunID == r.run && s.TenantID == r.tenant })
	}
	if stalled() {
		t.Error("the run is taken for stalled while a report of it is open")
	}
	if _, err := r.svc.RepairStalledRuns(ctx); err != nil {
		t.Fatal(err)
	}
	if ids, _ := r.portsCommands(t); len(ids) != 0 || r.stepStatus(t, r.portsSR) != "pending" {
		t.Fatalf("ports step %s with %d commands while a report is open, want pending and none", r.stepStatus(t, r.portsSR), len(ids))
	}

	ok, err := reports.FailStranded(ctx, ingestreport.FailedReport{ID: id, TenantID: r.tenant}, idle,
		ingestreport.Failure{Reason: ingestreport.FailNotSaved, Version: "v1"})
	if err != nil || !ok {
		t.Fatalf("the report was not marked failed: %v %v", ok, err)
	}
	// Here the server stops: nobody calls OnCommandIngested.
	if !stalled() {
		t.Fatal("the run is not found after its report was marked failed")
	}
	if _, err := r.svc.RepairStalledRuns(ctx); err != nil {
		t.Fatal(err)
	}
	if ids, targets := r.portsCommands(t); len(ids) != 1 || !slices.Contains(targets[0], "acme.test") || r.stepStatus(t, r.portsSR) != "queued" {
		t.Fatalf("ports step %s with commands for %v, want queued with one for the run's target", r.stepStatus(t, r.portsSR), targets)
	}
}
