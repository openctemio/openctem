package postgres

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var notSaved = ingestreport.Failure{Reason: ingestreport.FailNotSaved, Version: "v1"}

// A step run counts its reports that could not be saved, and no longer counts
// one that is sent again (docs/specs/lost-report-on-its-run.md).
func TestStepReportsNotSaved_DB(t *testing.T) {
	db := openHopDB(t)
	ctx := context.Background()
	reports := NewIngestReportRepository(&DB{DB: db})
	steps := NewStepRunRepository(&DB{DB: db})
	a, b := newHopTenant(t, db, 0), newHopTenant(t, db, 0)
	report := func(h *hopTenant, command any, state string) shared.ID {
		t.Helper()
		id := shared.NewID()
		hopExec(t, db, `INSERT INTO ingest_reports (id, tenant_id, sensor_id, report_id, command_id, state, media_type, header_digest, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'application/json', 'd', now() + interval '1 hour')`, id, h.tenant, h.sensor, shared.NewID(), command, state)
		return id
	}
	want := func(when string, h *hopTenant, n int) {
		t.Helper()
		sr, err := steps.GetByID(ctx, h.stepRun)
		if err != nil {
			t.Fatal(err)
		}
		if sr.ReportsNotSaved != n {
			t.Errorf("%s: %d reports not saved, want %d", when, sr.ReportsNotSaved, n)
		}
	}
	first, second := report(a, a.command, "processing"), report(a, a.command, "processing")
	done, loose := report(a, a.command, "completed"), report(a, nil, "processing")
	want("before", a, 0)

	// Both fail at the same moment: neither misses the other.
	var wg sync.WaitGroup
	for _, id := range []shared.ID{first, second} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := reports.MarkFailed(ctx, id, notSaved); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	want("two failed", a, 2)
	for _, id := range []shared.ID{first, done, loose} { // again, completed, without a run
		if err := reports.MarkFailed(ctx, id, notSaved); err != nil {
			t.Fatal(err)
		}
	}
	want("nothing new failed", a, 2)
	want("another organization", b, 0)

	if ok, err := reports.RunAgain(ctx, ingestreport.FailedReport{ID: first, TenantID: a.tenant}, ingestreport.Attempt{Now: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	want("one sent again", a, 1)
	hopExec(t, db, `DELETE FROM ingest_reports WHERE id = $1`, second)
	want("the failed report cleaned up", a, 1)
	if err := reports.MarkFailed(ctx, first, notSaved); err != nil {
		t.Fatal(err)
	}
	want("another one fails after the cleanup", a, 2)

	// A report that failed before they were counted is counted with the next.
	report(b, b.command, "failed")
	want("failed before the count existed", b, 0)
	next := report(b, b.command, "processing")
	if err := reports.MarkFailed(ctx, next, notSaved); err != nil {
		t.Fatal(err)
	}
	want("counted with the next one", b, 2)

	// A report of one organization never counts on a step of another.
	foreign := report(b, a.command, "processing")
	if err := reports.MarkFailed(ctx, foreign, notSaved); err != nil {
		t.Fatal(err)
	}
	want("a report of another organization", a, 2)
	want("and not on its own step", b, 2)
}

// A step that cannot be counted (its row is locked by someone else) does not
// keep the report from being failed: a dead job is told only once, and a step
// may wait for the report. The next report that fails counts both.
func TestStepReportsNotSaved_FailedWithoutTheCount_DB(t *testing.T) {
	db := openHopDB(t)
	ctx := context.Background()
	reports := NewIngestReportRepository(&DB{DB: db})
	steps := NewStepRunRepository(&DB{DB: db})
	h := newHopTenant(t, db, 0)
	report := func() shared.ID {
		t.Helper()
		id := shared.NewID()
		hopExec(t, db, `INSERT INTO ingest_reports (id, tenant_id, sensor_id, report_id, command_id, state, media_type, header_digest, expires_at)
			VALUES ($1, $2, $3, $4, $5, 'processing', 'application/json', 'd', now() + interval '1 hour')`, id, h.tenant, h.sensor, shared.NewID(), h.command)
		return id
	}
	check := func(when string, id shared.ID, n int) {
		t.Helper()
		rep, err := reports.GetByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		sr, err := steps.GetByID(ctx, h.stepRun)
		if err != nil {
			t.Fatal(err)
		}
		if rep.State != "failed" || sr.ReportsNotSaved != n {
			t.Errorf("%s: the report is %q and %d are counted, want failed and %d", when, rep.State, sr.ReportsNotSaved, n)
		}
	}
	first, second := report(), report()

	lock, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback() }()
	if _, err := lock.ExecContext(ctx, `SELECT 1 FROM scan_run_steps WHERE id = $1 FOR UPDATE`, h.stepRun.String()); err != nil {
		t.Fatal(err)
	}
	if err := reports.MarkFailed(ctx, first, notSaved); err != nil {
		t.Fatalf("the report was not failed because its step could not be counted: %v", err)
	}
	check("while the step is locked", first, 0)
	if err := lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := reports.MarkFailed(ctx, second, notSaved); err != nil {
		t.Fatal(err)
	}
	check("after the next one", second, 2)
}
