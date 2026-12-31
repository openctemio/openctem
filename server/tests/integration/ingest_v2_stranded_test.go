package integration

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// The server marks a job dead because its worker disappeared on the last
// attempt, and stops before it fails the report. A server that starts later
// fails the report, tells the step that waits for it, and the report runs again
// like any other failed one: its findings are there
// (docs/specs/lost-report-on-its-run.md, R2).
func TestIngestV2_ReportOfADeadJobIsFailedAfterARestart(t *testing.T) {
	r := newV2Rig(t, ingest.DefaultBlindingGuard())
	ctx := context.Background()
	tn := r.newTenant("semgrep")
	cmd := r.runCommand(tn, "semgrep", "", "completed", 0)
	var told []shared.ID
	r.svc.SetCommandIngestedHook(func(_ context.Context, _, id shared.ID) { told = append(told, id) })
	seg := tn.segment("semgrep", true, v2Finding{rule: "a", assetRef: "repo"})
	rep := r.openAs(tn, "0192a3b4-0000-7000-8000-0000000000f7", "worker", &cmd, seg)
	r.put(tn, rep, 0, seg)
	if !r.commit(tn, rep, 1) {
		t.Fatal("commit")
	}
	sqlExec(t, r.db, `UPDATE ingest_jobs SET status = 'completed' WHERE ingest_report_id = $1 AND segment_seq IS NULL`, rep.ID.String())
	sqlExec(t, r.db, `UPDATE ingest_jobs SET status = 'processing', attempts = max_attempts, locked_by = 'gone', locked_at = now() - interval '1 hour'
		WHERE ingest_report_id = $1 AND segment_seq = 0`, rep.ID.String())
	restart := func() protov2.ReportState {
		r.proc = r.newProc()
		r.proc.Housekeep(ctx)
		return r.status(rep).State
	}
	leftAlone := func() {
		sqlExec(t, r.db, `UPDATE ingest_reports SET updated_at = now() - interval '1 hour' WHERE id = $1`, rep.ID.String())
	}
	leftAlone()
	if s := restart(); s != protov2.StateQueued {
		t.Fatalf("report %s while a worker holds its job, want queued", s)
	}
	_, dead, err := r.jobs.ReleaseStale(ctx, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ours := false
	for _, j := range dead {
		ours = ours || (j.V2() != nil && j.V2().ReportRef == rep.ID)
	}
	if !ours {
		t.Fatal("the job is not dead")
	}

	if s := restart(); s != protov2.StateFailed {
		t.Fatalf("report %s after a restart, want failed", s)
	}
	if !slices.Equal(told, []shared.ID{cmd}) {
		t.Errorf("told %v that the command's reports are in, want %s once", told, cmd)
	}
	leftAlone()
	if restart(); len(told) != 1 {
		t.Errorf("told %d times, want once", len(told))
	}

	if s := r.serverRunsAgain(tn, rep, ""); s != protov2.StateQueued {
		t.Fatalf("report %s after its planned time, want queued", s)
	}
	r.process(rep, 0)
	if st := r.status(rep); st.State != protov2.StateCompleted || r.countFindings(tn, "") != 1 {
		t.Errorf("report %s with %d findings, want completed and 1", st.State, r.countFindings(tn, ""))
	}
}

// A report left behind more than 30 days ago is failed and its step told, and
// it is not saved late: its time is over. Its data stays 30 days from then: the
// cleanup of the same start does not take it (R2 of
// docs/specs/failed-report-runs-again.md).
func TestIngestV2_ReportLeftBehindLongAgoIsNotSaved(t *testing.T) {
	r := newV2Rig(t, ingest.DefaultBlindingGuard())
	ctx := context.Background()
	tn := r.newTenant("semgrep")
	cmd := r.runCommand(tn, "semgrep", "", "completed", 0)
	var told []shared.ID
	r.svc.SetCommandIngestedHook(func(_ context.Context, _, id shared.ID) { told = append(told, id) })
	seg := tn.segment("semgrep", true, v2Finding{rule: "a", assetRef: "repo"})
	rep := r.openAs(tn, "0192a3b4-0000-7000-8000-0000000000f8", "worker", &cmd, seg)
	r.put(tn, rep, 0, seg)
	if !r.commit(tn, rep, 1) {
		t.Fatal("commit")
	}
	sqlExec(t, r.db, `UPDATE ingest_jobs SET status = CASE WHEN segment_seq IS NULL THEN 'completed' ELSE 'dead' END WHERE ingest_report_id = $1`, rep.ID.String())
	sqlExec(t, r.db, `UPDATE ingest_reports SET updated_at = now() - interval '31 days' WHERE id = $1`, rep.ID.String())
	for _, version := range []string{"v1", "v2"} {
		r.proc = r.newProc()
		r.proc.SetRunAgain(func(_ context.Context, tenant shared.ID) error {
			if tenant != tn.tenant {
				return errors.New("not this test's")
			}
			return nil
		}, version)
		r.proc.Housekeep(ctx)
	}
	if !slices.Equal(told, []shared.ID{cmd}) {
		t.Errorf("told %v that the command's reports are in, want %s once", told, cmd)
	}
	var open int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM ingest_jobs WHERE ingest_report_id = $1 AND status = 'pending'`, rep.ID.String()).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 0 || r.countFindings(tn, "") != 0 {
		t.Errorf("%d jobs wait and %d findings were saved, want none", open, r.countFindings(tn, ""))
	}
	data := func() (n int) {
		t.Helper()
		if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM ingest_jobs WHERE ingest_report_id = $1 AND segment_seq = 0 AND octet_length(payload) > 0`,
			rep.ID.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if data() != 1 {
		t.Fatal("the data of the report went with the first cleanup")
	}
	sqlExec(t, r.db, `UPDATE ingest_reports SET stranded_at = now() - interval '29 days' WHERE id = $1`, rep.ID.String())
	r.proc = r.newProc()
	if r.proc.Housekeep(ctx); data() != 1 {
		t.Error("the data is gone 29 days after the report was marked")
	}
	sqlExec(t, r.db, `UPDATE ingest_reports SET stranded_at = now() - interval '31 days' WHERE id = $1`, rep.ID.String())
	r.proc = r.newProc()
	if r.proc.Housekeep(ctx); data() != 0 {
		t.Error("the data is still there 31 days after the report was marked")
	}
}
