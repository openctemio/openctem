package postgres

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// runAgainRig is one organization with reports in the states a test gives them.
type runAgainRig struct {
	t       *testing.T
	db      *sql.DB
	h       *hopTenant
	reports *IngestReportRepository
}

func newRunAgainRig(t *testing.T) *runAgainRig {
	db := openHopDB(t)
	return &runAgainRig{t: t, db: db, h: newHopTenant(t, db, 0), reports: NewIngestReportRepository(&DB{DB: db})}
}

// report is a committed report of one segment and its commit, with their job states.
func (r *runAgainRig) report(state, segment, commit string) shared.ID {
	r.t.Helper()
	id := shared.NewID()
	hopExec(r.t, r.db, `INSERT INTO ingest_reports (id, tenant_id, sensor_id, report_id, command_id, state, media_type, header_digest, expires_at, committed_at, segment_count)
		VALUES ($1, $2, $3, $4, $5, $6, 'application/json', 'd', now() + interval '1 hour', now(), 1)`, id, r.h.tenant, r.h.sensor, shared.NewID(), r.h.command, state)
	for i, status := range []string{segment, commit} {
		var seq any
		if i == 0 {
			seq = 0
		}
		job := shared.NewID()
		hopExec(r.t, r.db, `INSERT INTO ingest_jobs (id, tenant_id, sensor_id, report_id, payload, payload_sha, status, attempts, protocol, ingest_report_id, segment_seq, content_digest, media_type)
			VALUES ($1, $2, $3, $7, 'sealed', decode(md5($7), 'hex'), $4, 5, 2, $5, $6, 'd', 'application/json')`, job, r.h.tenant, r.h.sensor, status, id, seq, job.String())
	}
	return id
}

func (r *runAgainRig) fail(id shared.ID, reason ingestreport.FailReason, version string) {
	r.t.Helper()
	if err := r.reports.MarkFailed(context.Background(), id, ingestreport.Failure{Reason: reason, Version: version}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *runAgainRig) due(at time.Time, version string, skip ...shared.ID) []shared.ID {
	r.t.Helper()
	all, err := r.reports.DueToRunAgain(context.Background(), at, version, skip, 1000)
	if err != nil {
		r.t.Fatal(err)
	}
	var mine []shared.ID
	for _, f := range all {
		if f.TenantID == r.h.tenant {
			mine = append(mine, f.ID)
		}
	}
	return mine
}

func (r *runAgainRig) failed(id shared.ID) ingestreport.FailedReport {
	return ingestreport.FailedReport{ID: id, TenantID: r.h.tenant}
}

func (r *runAgainRig) runAgain(id shared.ID, at time.Time, version string) bool {
	r.t.Helper()
	ok, err := r.reports.RunAgain(context.Background(), r.failed(id), ingestreport.Attempt{Now: at, ExpiresAt: at.Add(time.Hour), Version: version, Automatic: true})
	if err != nil {
		r.t.Fatal(err)
	}
	return ok
}

func (r *runAgainRig) jobs(id shared.ID) (segment, commit string) {
	r.t.Helper()
	if err := r.db.QueryRowContext(context.Background(), `SELECT max(status) FILTER (WHERE segment_seq IS NOT NULL), max(status) FILTER (WHERE segment_seq IS NULL)
		FROM ingest_jobs WHERE ingest_report_id = $1`, id.String()).Scan(&segment, &commit); err != nil {
		r.t.Fatal(err)
	}
	return segment, commit
}

// A report the server could not save is due 1, 6 and 24 hours after its first
// failure and then never again, except once with every other server version.
func TestFailedReportRunsAgain_Plan_DB(t *testing.T) {
	r := newRunAgainRig(t)
	id := r.report("queued", "dead", "completed")
	r.fail(id, ingestreport.FailNotSaved, "v1")
	start := time.Now()
	for _, after := range []time.Duration{time.Hour, 6 * time.Hour, 24 * time.Hour} {
		// The clock of the database does not move: what lies in the past is
		// moved instead.
		hopExec(t, r.db, `UPDATE ingest_reports SET failed_at = now() WHERE id = $1`, id)
		if got := r.due(start.Add(after-time.Minute), "v1"); len(got) != 0 {
			t.Fatalf("due before %s", after)
		}
		at := start.Add(after + time.Minute)
		if got := r.due(at, "v1"); len(got) != 1 || !r.runAgain(id, at, "v1") {
			t.Fatalf("not due %s after the failure: %v", after, got)
		}
		if seg, _ := r.jobs(id); seg != "pending" {
			t.Fatalf("the dead job is %q, want pending", seg)
		}
		hopExec(t, r.db, `UPDATE ingest_jobs SET status = 'dead' WHERE ingest_report_id = $1 AND segment_seq IS NOT NULL`, id)
		r.fail(id, ingestreport.FailNotSaved, "v1")
	}
	if got := r.due(start.Add(1000*time.Hour), "v1"); len(got) != 0 {
		t.Fatal("due a fourth time")
	}
	if r.runAgain(id, start, "v1") {
		t.Fatal("ran again without being due")
	}
	for _, version := range []string{"v2", "v3"} {
		if got := r.due(start, version); len(got) != 1 || !r.runAgain(id, start, version) {
			t.Fatalf("%s does not run it", version)
		}
		hopExec(t, r.db, `UPDATE ingest_jobs SET status = 'dead' WHERE ingest_report_id = $1 AND segment_seq IS NOT NULL`, id)
		r.fail(id, ingestreport.FailNotSaved, version)
		// Two versions side by side during an upgrade do not take turns.
		for _, again := range []string{"v1", "v2", version} {
			if got := r.due(start, again); len(got) != 0 {
				t.Fatalf("%s runs it again after %s", again, version)
			}
		}
	}
}

// A refused report, one of a skipped organization and one that is not failed
// are never due; one that failed before reasons were kept is due once, unless
// the worker had refused it.
func TestFailedReportRunsAgain_WhoIsDue_DB(t *testing.T) {
	r := newRunAgainRig(t)
	later := time.Now().Add(1000 * time.Hour)
	for _, reason := range []ingestreport.FailReason{ingestreport.FailSensorNotTrusted, ingestreport.FailRunNotCurrent} {
		id := r.report("queued", "dead", "dead")
		r.fail(id, reason, "v1")
		if len(r.due(later, "v2")) != 0 || r.runAgain(id, later, "v2") {
			t.Errorf("%s: the server ran it again", reason)
		}
	}
	r.report("completed", "completed", "completed")
	refused := r.report("failed", "dead", "completed")
	hopExec(t, r.db, `UPDATE ingest_jobs SET public_error = 'report_dropped' WHERE ingest_report_id = $1 AND status = 'dead'`, refused)
	if got := r.due(later, "v2"); len(got) != 0 {
		t.Fatalf("due: %v", got)
	}
	old := r.report("failed", "dead", "completed")
	if got := r.due(later, "v2"); len(got) != 1 || got[0] != old {
		t.Fatalf("due %v, want %s", got, old)
	}
	if got := r.due(later, "v2", r.h.tenant); len(got) != 0 {
		t.Fatalf("a skipped organization is due: %v", got)
	}
	// The sensor may still send a refused report again: the worker checks it.
	if ok, err := r.reports.RunAgain(context.Background(), r.failed(refused), ingestreport.Attempt{Now: later, ExpiresAt: later}); err != nil || !ok {
		t.Errorf("a new delivery of a refused report: %v %v", ok, err)
	}
}

// The report, its jobs and the figure on its step change together, once.
func TestFailedReportRunsAgain_InOneStep_DB(t *testing.T) {
	r := newRunAgainRig(t)
	ctx := context.Background()
	steps := NewStepRunRepository(&DB{DB: r.db})
	lost := func() int {
		sr, err := steps.GetByID(ctx, r.h.stepRun)
		if err != nil {
			t.Fatal(err)
		}
		return sr.ReportsNotSaved
	}
	at := time.Now().Add(2 * time.Hour)
	id := r.report("queued", "dead", "completed")
	r.fail(id, ingestreport.FailNotSaved, "v1")
	if lost() != 1 {
		t.Fatalf("%d reports missing, want 1", lost())
	}
	// A job that still runs may be about to die: nothing changes.
	hopExec(t, r.db, `UPDATE ingest_jobs SET status = 'processing' WHERE ingest_report_id = $1 AND segment_seq IS NOT NULL`, id)
	if r.runAgain(id, at, "v1") || lost() != 1 {
		t.Fatal("ran again while a job of it runs")
	}
	hopExec(t, r.db, `UPDATE ingest_jobs SET status = 'dead' WHERE ingest_report_id = $1 AND segment_seq IS NOT NULL`, id)
	// Another organization cannot run it, by a new delivery either.
	for _, automatic := range []bool{true, false} {
		ok, err := r.reports.RunAgain(ctx, ingestreport.FailedReport{ID: id, TenantID: shared.NewID()}, ingestreport.Attempt{Now: at, ExpiresAt: at, Version: "v1", Automatic: automatic})
		if segment, _ := r.jobs(id); err != nil || ok || segment != "dead" || lost() != 1 {
			t.Fatalf("another organization ran the report: %v %v, its job is %s", ok, err, segment)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ran := 0
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := r.reports.RunAgain(ctx, r.failed(id), ingestreport.Attempt{Now: at, ExpiresAt: at, Version: "v1", Automatic: true})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			if ok {
				ran++
			}
		}()
	}
	wg.Wait()
	rep, err := r.reports.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	seg, commit := r.jobs(id)
	if ran != 1 || rep.State != protov2.StateQueued || rep.FailedAt == nil || seg != "pending" || commit != "completed" || lost() != 0 {
		t.Fatalf("ran %d times, report %s (failed at %v), jobs %s/%s, %d missing", ran, rep.State, rep.FailedAt, seg, commit, lost())
	}

	// Every segment stored and only the finish failed: the commit runs again,
	// never a segment whose data is gone.
	id = r.report("queued", "completed", "completed")
	r.fail(id, ingestreport.FailNotSaved, "v1")
	if !r.runAgain(id, at, "v1") {
		t.Fatal("not run again")
	}
	if seg, commit := r.jobs(id); seg != "completed" || commit != "pending" {
		t.Fatalf("jobs %s/%s, want completed/pending", seg, commit)
	}
}

// A failed report is kept 30 days from its first failure by both cleanups;
// running it again does not extend that.
func TestFailedReportRunsAgain_Kept_DB(t *testing.T) {
	r := newRunAgainRig(t)
	ctx := context.Background()
	young := r.report("queued", "dead", "dead")
	jobs := NewIngestJobRepository(&DB{DB: r.db})
	// Far in the past, so nothing else in the database is old enough.
	cutoff := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	kept := func(id shared.ID) bool {
		var n int
		if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM ingest_reports WHERE id = $1`, id.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	for name, purge := range map[string]func() error{
		"staging": func() error { _, err := r.reports.PurgeStaging(ctx, cutoff, 100); return err },
		"queue":   func() error { _, err := jobs.PurgeFinishedReportsForPlatform(ctx, cutoff, 100); return err },
	} {
		// Its own report for each: the cleanup before deleted the last one.
		old := r.report("queued", "dead", "dead")
		r.fail(young, ingestreport.FailNotSaved, "v1")
		r.fail(old, ingestreport.FailNotSaved, "v1")
		hopExec(t, r.db, `UPDATE ingest_reports SET failed_at = $2 WHERE id = $1`, old, cutoff.Add(-time.Minute))
		if ok, err := r.reports.RunAgain(ctx, r.failed(old), ingestreport.Attempt{Now: time.Now(), ExpiresAt: time.Now()}); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if err := purge(); err != nil {
			t.Fatal(err)
		}
		if !kept(old) {
			t.Fatalf("%s: a report that runs again was deleted", name)
		}
		r.fail(old, ingestreport.FailNotSaved, "v1") // changed now, first failed long ago
		if err := purge(); err != nil {
			t.Fatal(err)
		}
		if kept(old) || !kept(young) {
			t.Errorf("%s: old kept %v, young kept %v, want false and true", name, kept(old), kept(young))
		}
	}
	if ingestreport.Retention != 30*24*time.Hour {
		t.Errorf("kept %s, want 30 days", ingestreport.Retention)
	}
}
