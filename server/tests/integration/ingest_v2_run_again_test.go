package integration

// A report the server could not save runs again by itself
// (docs/specs/failed-report-runs-again.md).

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// lastAttemptFails runs a segment's job on its last attempt, which must fail,
// and leaves the job as the worker does: dead.
func (r *v2Rig) lastAttemptFails(rep *ingestreport.Report, seq int) error {
	r.t.Helper()
	sqlExec(r.t, r.db, `UPDATE ingest_jobs SET attempts = max_attempts WHERE ingest_report_id = $1 AND segment_seq = $2`, rep.ID.String(), seq)
	err := r.processOnce(rep.ID, seq)
	if err == nil {
		r.t.Fatalf("segment %d was saved, want a failure", seq)
	}
	sqlExec(r.t, r.db, `UPDATE ingest_jobs SET status = 'dead' WHERE ingest_report_id = $1 AND segment_seq = $2`, rep.ID.String(), seq)
	return err
}

// serverRunsAgain lets the planned time of the report come and the server look
// once. Only the test's organization takes part: the database is shared.
func (r *v2Rig) serverRunsAgain(tn v2Tenant, rep *ingestreport.Report, version string) protov2.ReportState {
	r.t.Helper()
	sqlExec(r.t, r.db, `UPDATE ingest_reports SET redrive_at = now() - interval '1 minute' WHERE id = $1 AND redrive_at IS NOT NULL`, rep.ID.String())
	r.proc = r.newProc() // a server that has not looked yet
	r.proc.SetRunAgain(func(_ context.Context, tenant shared.ID) error {
		if tenant != tn.tenant {
			return errors.New("not this test's")
		}
		return nil
	}, version)
	r.proc.Housekeep(context.Background())
	return r.status(rep).State
}

func sqlExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%v\n%s", err, q)
	}
}

// Scenarios 1 and 2: 3 of 5 parts are stored, the store fails for the others,
// the fault is repaired and the server runs the report again by itself: the
// findings are those of one clean run and the run no longer misses a report.
func TestIngestV2_FailedReportRunsAgain(t *testing.T) {
	ff := &flakyFindings{err: &pq.Error{Code: "40P01", Message: "deadlock detected"}}
	r := newFaultV2Rig(t, &v2RigRepos{findings: func(p *postgres.FindingRepository) vulnerability.FindingRepository {
		ff.FindingRepository = p
		return ff
	}})
	tn := r.newTenant("semgrep")
	cmd := r.runCommand(tn, "semgrep", "", "completed", 0)
	rep := r.openAs(tn, "0192a3b4-0000-7000-8000-0000000000f1", "worker", &cmd, tn.segment("semgrep", true))
	rules := []string{"a", "b", "c", "d", "e"}
	for i, rule := range rules {
		r.put(tn, rep, i, tn.segment("semgrep", true, v2Finding{rule: rule, assetRef: "repo"}))
	}
	for seq := range 3 {
		r.process(rep, seq)
	}
	if !r.commit(tn, rep, 5) {
		t.Fatal("commit")
	}
	ff.fails.Store(2)
	r.lastAttemptFails(rep, 3)
	r.lastAttemptFails(rep, 4)
	if s := r.status(rep).State; s != protov2.StateFailed {
		t.Fatalf("report %s, want failed", s)
	}

	if s := r.serverRunsAgain(tn, rep, ""); s != protov2.StateQueued {
		t.Fatalf("report %s after the server looked, want queued", s)
	}
	r.process(rep, 3)
	r.process(rep, 4)
	st := r.status(rep)
	if st.State != protov2.StateCompleted || st.Accepted.Findings != 5 || st.Rejected.Findings != 0 {
		t.Fatalf("after the new run: %+v", st)
	}
	if n := r.countFindings(tn, ""); n != 5 {
		t.Errorf("%d findings, want 5 as after one clean run", n)
	}
	if n := r.countAssets(tn); n != 1 {
		t.Errorf("%d assets, want 1", n)
	}
	if s := r.serverRunsAgain(tn, rep, "another"); s != protov2.StateCompleted {
		t.Errorf("a stored report is %s after another version looked", s)
	}
}

// Scenario 3: a newer scan ran while the report waited. What the newer scan
// closed stays closed, what it saw keeps its sighting and details, what the old
// report does not list stays open, and what only the old report saw is stored
// with the time it was seen.
func TestIngestV2_FailedReportRunsAgain_AfterANewerScan(t *testing.T) {
	ff := &flakyFindings{err: &pq.Error{Code: "40P01", Message: "deadlock detected"}}
	r := newFaultV2Rig(t, &v2RigRepos{findings: func(p *postgres.FindingRepository) vulnerability.FindingRepository {
		ff.FindingRepository = p
		return ff
	}})
	tn := r.newTenant("semgrep")
	base, old, newer := r.runCommand(tn, "semgrep", "", "completed", 0), r.runCommand(tn, "semgrep", "", "completed", 0), r.runCommand(tn, "semgrep", "", "completed", 0)
	segment := func(snippet string, rules ...string) *ctis.Report {
		var fs []v2Finding
		for _, rule := range rules {
			fs = append(fs, v2Finding{rule: rule, assetRef: "repo"})
		}
		seg := tn.segment("semgrep", true, fs...)
		seg.Metadata.GeneratedAt = time.Now()
		for i := range seg.Findings {
			seg.Findings[i].Description = snippet
		}
		return seg
	}
	send := func(id string, cmd *shared.ID, seg *ctis.Report) {
		t.Helper()
		if st := r.sendWhole(tn, r.openAs(tn, id, "worker", cmd, seg), seg); st.State != protov2.StateCompleted {
			t.Fatalf("report %s: %+v", id, st)
		}
	}
	const oldID, newerID = "0192a3b4-0000-7000-8000-0000000000a2", "0192a3b4-0000-7000-8000-0000000000a3"
	send("0192a3b4-0000-7000-8000-0000000000a1", &base, segment("base", "fixed", "stays"))
	seg := segment("old", "fixed", "stays", "only-old")
	rep := r.openAs(tn, oldID, "worker", &old, seg)
	r.put(tn, rep, 0, seg)
	ff.fails.Store(1)
	r.lastAttemptFails(rep, 0)
	if !r.commit(tn, rep, 1) {
		// A failed report takes its commit once it runs again.
		t.Log("the commit waits")
	}
	send(newerID, &newer, segment("newer", "stays", "only-newer"))

	type row struct {
		status, scan, description string
		seen                      time.Time
	}
	read := func(rule string) row {
		t.Helper()
		var x row
		if err := r.db.QueryRowContext(context.Background(), `SELECT status, COALESCE(scan_id, ''), COALESCE(description, ''), last_seen_at FROM findings WHERE tenant_id = $1 AND rule_id = $2`,
			tn.tenant.String(), rule).Scan(&x.status, &x.scan, &x.description, &x.seen); err != nil {
			t.Fatalf("%s: %v", rule, err)
		}
		return x
	}
	fixed, stays, onlyNewer := read("fixed"), read("stays"), read("only-newer")
	if fixed.status != "resolved" || stays.scan != newerID {
		t.Fatalf("before: fixed %+v, stays %+v", fixed, stays)
	}

	if s := r.serverRunsAgain(tn, rep, ""); s != protov2.StateReceiving && s != protov2.StateQueued {
		t.Fatalf("report %s, want it to run", s)
	}
	r.process(rep, 0)
	if r.status(rep).State == protov2.StateReceiving && !r.commit(tn, rep, 1) {
		t.Fatal("commit")
	}
	if st := r.status(rep); st.State != protov2.StateCompleted || st.Accepted.Findings != 3 || st.AutoResolved != 0 {
		t.Fatalf("after the new run: %+v", st)
	}
	if got := read("fixed"); got.status != "resolved" || got.seen.Before(fixed.seen) {
		t.Errorf("closed by the newer scan: %+v, was %+v", got, fixed)
	}
	if got := read("stays"); got != stays {
		t.Errorf("seen by the newer scan: %+v, was %+v", got, stays)
	}
	if got := read("only-newer"); got != onlyNewer {
		t.Errorf("not in the old report: %+v, was %+v", got, onlyNewer)
	}
	if got := read("only-old"); got.status != "new" || got.scan != oldID || got.seen.After(rep.ReceivedAt.Add(time.Second)) {
		t.Errorf("only the old report saw it: %+v, want new, seen by %s before %s", got, oldID, rep.ReceivedAt)
	}
	var branchScan string
	var branchSeen time.Time
	if err := r.db.QueryRowContext(context.Background(), `SELECT o.last_seen_scan_id, o.last_seen_at FROM finding_branch_occurrences o JOIN findings f ON f.id = o.finding_id
		WHERE f.tenant_id = $1 AND f.rule_id = 'stays'`, tn.tenant.String()).Scan(&branchScan, &branchSeen); err != nil {
		t.Fatal(err)
	}
	if branchScan != newerID {
		t.Errorf("the branch's last sighting is %s, want the newer scan's", branchScan)
	}
}

// Requirement R5: the sensor was revoked while the report waited. The checks
// of a new delivery refuse it, nothing is stored, and no version of the server
// runs it again.
func TestIngestV2_FailedReportRunsAgain_RevokedSensor(t *testing.T) {
	ff := &flakyFindings{err: &pq.Error{Code: "40P01", Message: "deadlock detected"}}
	r := newFaultV2Rig(t, &v2RigRepos{findings: func(p *postgres.FindingRepository) vulnerability.FindingRepository {
		ff.FindingRepository = p
		return ff
	}})
	tn := r.newTenant("semgrep")
	cmd := r.runCommand(tn, "semgrep", "", "completed", 0)
	seg := tn.segment("semgrep", true, v2Finding{rule: "a", assetRef: "repo"})
	rep := r.openAs(tn, "0192a3b4-0000-7000-8000-0000000000b1", "worker", &cmd, seg)
	r.put(tn, rep, 0, seg)
	if !r.commit(tn, rep, 1) {
		t.Fatal("commit")
	}
	ff.fails.Store(1)
	r.lastAttemptFails(rep, 0)
	sqlExec(t, r.db, `UPDATE sensors SET status = 'revoked' WHERE id = $1`, tn.sensor.String())
	if s := r.serverRunsAgain(tn, rep, "v1"); s != protov2.StateQueued {
		t.Fatalf("report %s, want queued", s)
	}
	var refused *ingestjob.PermanentError
	if err := r.lastAttemptFails(rep, 0); !errors.As(err, &refused) {
		t.Fatalf("a revoked sensor's report: %v, want it refused", err)
	}
	if n := r.countFindings(tn, ""); n != 0 {
		t.Errorf("%d findings of a revoked sensor stored", n)
	}
	sqlExec(t, r.db, `UPDATE sensors SET status = 'active' WHERE id = $1`, tn.sensor.String())
	if s := r.serverRunsAgain(tn, rep, "v2"); s != protov2.StateFailed {
		t.Errorf("report %s after a new version started, want it to wait for a person", s)
	}
}
