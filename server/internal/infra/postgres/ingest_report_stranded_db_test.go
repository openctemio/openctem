package postgres

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// Only a report nothing works on any more is stranded, only once it was left
// alone for a while, and failing it counts it on its step once.
func TestStrandedReports_DB(t *testing.T) {
	r := newRunAgainRig(t)
	ctx := context.Background()
	const idle = 10 * time.Minute
	failed := ingestreport.Failure{Reason: ingestreport.FailNotSaved, Version: "v1"}
	age := func(id shared.ID) {
		hopExec(t, r.db, `UPDATE ingest_reports SET updated_at = now() - interval '11 minutes' WHERE id = $1`, id)
	}
	listed := func(id shared.ID) bool {
		all, err := r.reports.ListStranded(ctx, idle, 10000)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(all, r.failed(id))
	}
	state := func(id shared.ID) protov2.ReportState {
		rep, err := r.reports.GetByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return rep.State
	}
	lost := func() int {
		sr, err := NewStepRunRepository(&DB{DB: r.db}).GetByID(ctx, r.h.stepRun)
		if err != nil {
			t.Fatal(err)
		}
		return sr.ReportsNotSaved
	}
	want := 0
	for _, c := range []struct {
		name, state, segment, commit string
		stranded                     bool
	}{
		{"a dead segment", "queued", "dead", "completed", true},
		{"a dead commit", "queued", "completed", "dead", true},
		{"a dead segment before the commit", "receiving", "dead", "completed", true},
		{"a finish that was cut off", "processing", "completed", "completed", true},
		{"a job still waits", "queued", "dead", "pending", false},
		{"a job still runs", "queued", "processing", "dead", false},
		{"the finish still runs", "processing", "completed", "processing", false},
		{"every job is done", "queued", "completed", "completed", false},
		{"completed", "completed", "dead", "completed", false},
		{"expired", "expired", "dead", "completed", false},
		{"failed already", "failed", "dead", "dead", false},
	} {
		id := r.report(c.state, c.segment, c.commit)
		if listed(id) {
			t.Errorf("%s: stranded the moment it changed", c.name)
		}
		if ok, err := r.reports.FailStranded(ctx, r.failed(id), idle, failed); err != nil || ok {
			t.Errorf("%s: failed the moment it changed: %v %v", c.name, ok, err)
		}
		age(id)
		if got := listed(id); got != c.stranded {
			t.Errorf("%s: listed %v, want %v", c.name, got, c.stranded)
		}
		ok, err := r.reports.FailStranded(ctx, r.failed(id), idle, failed)
		if err != nil || ok != c.stranded {
			t.Errorf("%s: failed %v (%v), want %v", c.name, ok, err, c.stranded)
		}
		if !c.stranded {
			if s := state(id); string(s) != c.state {
				t.Errorf("%s: state %s, want %s untouched", c.name, s, c.state)
			}
			continue
		}
		want++
		if s := state(id); s != protov2.StateFailed || lost() != want {
			t.Errorf("%s: state %s, %d reports missing on the step, want failed and %d", c.name, s, lost(), want)
		}
		age(id)
		if ok, err := r.reports.FailStranded(ctx, r.failed(id), idle, failed); err != nil || ok || listed(id) || lost() != want {
			t.Errorf("%s: failed twice (%v %v)", c.name, ok, err)
		}
		// It is a failed report like any other: the server runs it again.
		if !r.runAgain(id, time.Now().Add(2*time.Hour), "v1") {
			t.Errorf("%s: does not run again", c.name)
		}
		want--
	}
}

// A report left behind counts from its last change, not from when it was
// noticed: after 30 days it is failed and counted on its step, and never run
// again, by no server version. Another organization cannot fail it.
func TestStrandedReports_LeftBehindLongAgo_DB(t *testing.T) {
	r := newRunAgainRig(t)
	ctx := context.Background()
	const idle = 10 * time.Minute
	failed := ingestreport.Failure{Reason: ingestreport.FailNotSaved, Version: "v1"}
	id := r.report("queued", "dead", "completed")
	hopExec(t, r.db, `UPDATE ingest_reports SET updated_at = now() - interval '31 days' WHERE id = $1`, id)
	other := ingestreport.FailedReport{ID: id, TenantID: shared.NewID()}
	if ok, err := r.reports.FailStranded(ctx, other, idle, failed); err != nil || ok {
		t.Fatalf("another organization failed the report: %v %v", ok, err)
	}
	if ok, err := r.reports.FailStranded(ctx, r.failed(id), idle, failed); err != nil || !ok {
		t.Fatalf("not failed: %v %v", ok, err)
	}
	rep, err := r.reports.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if rep.FailedAt == nil || time.Since(*rep.FailedAt) < 30*24*time.Hour {
		t.Errorf("failed at %v, want its last change 31 days ago", rep.FailedAt)
	}
	sr, err := NewStepRunRepository(&DB{DB: r.db}).GetByID(ctx, r.h.stepRun)
	if err != nil || sr.ReportsNotSaved != 1 {
		t.Errorf("%d reports missing on the step (%v), want 1", sr.ReportsNotSaved, err)
	}
	for _, version := range []string{"v1", "v2"} {
		for _, at := range []time.Time{time.Now(), time.Now().Add(100 * time.Hour)} {
			if len(r.due(at, version)) != 0 || r.runAgain(id, at, version) {
				t.Errorf("%s runs a report again that was left behind 31 days ago", version)
			}
		}
	}
}

// The server runs a failed report again up to 30 days after it first failed and
// not a moment later, by plan or by a new version, also when no cleanup ran.
func TestFailedReportRunsAgain_UntilItIsNoLongerKept_DB(t *testing.T) {
	r := newRunAgainRig(t)
	now := time.Now().Truncate(time.Microsecond)
	for _, version := range []string{"v1", "v2"} { // v1 failed it: its plan; v2: a new version
		id := r.report("queued", "dead", "completed")
		r.fail(id, ingestreport.FailNotSaved, "v1")
		last := now.Add(-ingestreport.Retention)
		hopExec(t, r.db, `UPDATE ingest_reports SET failed_at = $2, redrive_at = $3 WHERE id = $1`, id, last.Add(-time.Microsecond), now.Add(-time.Hour))
		if len(r.due(now, version)) != 0 || r.runAgain(id, now, version) {
			t.Errorf("%s: runs after the 30 days", version)
		}
		hopExec(t, r.db, `UPDATE ingest_reports SET failed_at = $2 WHERE id = $1`, id, last)
		if len(r.due(now, version)) != 1 || !r.runAgain(id, now, version) {
			t.Errorf("%s: does not run within the 30 days", version)
		}
	}
}
