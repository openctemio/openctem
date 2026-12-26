package integration

import (
	"context"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// A job that ends dead without its processor having failed the report (a crash
// while saving, a worker gone on the last attempt) fails the report, and a step
// waiting for it goes on; a completed report stays completed
// (docs/specs/lost-report-on-its-run.md, scenario 2).
func TestIngestV2_DeadJobFailsItsReport(t *testing.T) {
	r := newV2Rig(t, ingest.DefaultBlindingGuard())
	tn := r.newTenant("semgrep")
	ctx := context.Background()
	command := shared.NewID()
	if _, err := r.db.ExecContext(ctx, `INSERT INTO commands (id, tenant_id, sensor_id, type, status, payload) VALUES ($1, $2, $3, 'scan', 'completed', '{}')`,
		command.String(), tn.tenant.String(), tn.sensor.String()); err != nil {
		t.Fatal(err)
	}
	var told []shared.ID
	r.svc.SetCommandIngestedHook(func(_ context.Context, _, id shared.ID) { told = append(told, id) })
	jobs := ingest.NewJobProcessor(r.svc)
	jobs.SetV2(r.proc)

	seg := tn.segment("semgrep", true, v2Finding{rule: "r1", assetRef: "repo"})
	rep := r.open(tn, ctis.NewReportID(), seg)
	// The segment arrives while the report still takes segments; then saving starts.
	r.put(tn, rep, 0, seg)
	if _, err := r.db.ExecContext(ctx, `UPDATE ingest_reports SET command_id = $2, state = 'processing' WHERE id = $1`, rep.ID.String(), command.String()); err != nil {
		t.Fatal(err)
	}
	job, err := r.jobs.GetV2Segment(ctx, rep.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	state := func() protov2.ReportState {
		t.Helper()
		got, err := r.reports.GetByID(ctx, rep.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.State
	}
	jobs.DeadLetter(ctx, job, ingestjob.ErrorApplyFailed)
	if s := state(); s != protov2.StateFailed {
		t.Errorf("the report of a dead job is %q, want failed", s)
	}
	if len(told) != 1 || told[0] != command {
		t.Errorf("told %v that the command's reports are in, want %s once", told, command)
	}
	// Told again, as after a last attempt that failed the report itself.
	jobs.DeadLetter(ctx, job, ingestjob.ErrorApplyFailed)
	if len(told) != 1 {
		t.Errorf("told %d times, want once", len(told))
	}

	if _, err := r.db.ExecContext(ctx, `UPDATE ingest_reports SET state = 'completed' WHERE id = $1`, rep.ID.String()); err != nil {
		t.Fatal(err)
	}
	jobs.DeadLetter(ctx, job, ingestjob.ErrorApplyFailed)
	if s := state(); s != protov2.StateCompleted {
		t.Errorf("a completed report is %q after a dead job, want completed", s)
	}
}
