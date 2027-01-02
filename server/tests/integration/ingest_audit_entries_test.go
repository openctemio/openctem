package integration

// docs/specs/intake-audit-entries.md: every report intake has its audit entry.
// One test per scenario; the process stopping between two writes is a queue
// that no longer takes anything.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/controller"
	"github.com/openctemio/openctem/server/internal/infra/jobs"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// flakyAuditQueue fails to take entries while begin or end is above 0.
type flakyAuditQueue struct {
	*postgres.DurableJobRepository
	begin, end atomic.Int32
	err        error
}

func (q *flakyAuditQueue) Enqueue(ctx context.Context, delay time.Duration, jobs ...durablejob.Job) error {
	if q.begin.Add(-1) >= 0 {
		return q.err
	}
	return q.DurableJobRepository.Enqueue(ctx, delay, jobs...)
}

func (q *flakyAuditQueue) EnqueueInstead(ctx context.Context, instead durablejob.Job, jobs ...durablejob.Job) error {
	if q.end.Add(-1) >= 0 {
		return q.err
	}
	return q.DurableJobRepository.EnqueueInstead(ctx, instead, jobs...)
}

var (
	errProcessGone  = errors.New("the process is gone")
	errSlowDatabase = fmt.Errorf("queue: %w", context.DeadlineExceeded)
	errDeadlock     = &pq.Error{Code: "40P01", Message: "deadlock detected"}
)

type auditEntryRow struct {
	Action, Result, Message, Resource, Email string
	HasActor                                 bool
	At                                       time.Time
	Metadata                                 map[string]any
}

func (r *v2Rig) entries(tn v2Tenant) []auditEntryRow {
	r.t.Helper()
	rows, err := r.db.QueryContext(context.Background(), `
		SELECT action, result, COALESCE(message, ''), COALESCE(resource_id, ''), COALESCE(actor_email, ''), actor_id IS NOT NULL,
			logged_at, metadata
		FROM audit_logs WHERE tenant_id = $1 ORDER BY logged_at`, tn.tenant.String())
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []auditEntryRow
	for rows.Next() {
		var e auditEntryRow
		var raw []byte
		if err := rows.Scan(&e.Action, &e.Result, &e.Message, &e.Resource, &e.Email, &e.HasActor, &e.At, &raw); err != nil {
			r.t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &e.Metadata); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
	return out
}

func (r *v2Rig) countEntries(tn v2Tenant, action string) int {
	r.t.Helper()
	n := 0
	for _, e := range r.entries(tn) {
		if e.Action == action {
			n++
		}
	}
	return n
}

// waitingEntries is how many entries are not written yet.
func (r *v2Rig) waitingEntries(tn v2Tenant) int {
	r.t.Helper()
	var n int
	if err := r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM durable_jobs WHERE tenant_id = $1 AND kind = 'audit_entry'`,
		tn.tenant.String()).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// anHourLater makes everything that waits due.
func (r *v2Rig) anHourLater(tn v2Tenant) {
	r.t.Helper()
	if _, err := r.db.ExecContext(context.Background(), `UPDATE durable_jobs SET next_attempt_at = now() WHERE tenant_id = $1`, tn.tenant.String()); err != nil {
		r.t.Fatal(err)
	}
}

// tenantJobs claims the due jobs of one organization: other tests share the
// database.
type tenantJobs struct {
	*postgres.DurableJobRepository
	r  *v2Rig
	tn v2Tenant
}

func (s tenantJobs) Claim(ctx context.Context, _ []durablejob.Kind, limit int, _ time.Duration) ([]durablejob.Claimed, error) {
	rows, err := s.r.db.QueryContext(ctx, `
		UPDATE durable_jobs SET status = 'processing', attempts = attempts + 1, locked_until = now() + interval '1 minute'
		WHERE id IN (SELECT id FROM durable_jobs WHERE tenant_id = $1 AND kind = 'audit_entry' AND status = 'pending'
			AND next_attempt_at <= now() ORDER BY next_attempt_at LIMIT $2)
		RETURNING id, subject_id, COALESCE(payload, ''), attempts`, s.tn.tenant.String(), limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []durablejob.Claimed
	for rows.Next() {
		c := durablejob.Claimed{Job: durablejob.Job{Kind: durablejob.KindAuditEntry, TenantID: s.tn.tenant}}
		var id, subject string
		if err := rows.Scan(&id, &subject, &c.Payload, &c.Attempts); err != nil {
			return nil, err
		}
		c.ID, c.SubjectID = shared.MustIDFromString(id), shared.MustIDFromString(subject)
		out = append(out, c)
	}
	return out, rows.Err()
}

// writeEntries runs the worker once for the organization.
func (r *v2Rig) writeEntries(tn v2Tenant) {
	r.t.Helper()
	db := &postgres.DB{DB: r.db}
	c := controller.NewAuditEntriesController(tenantJobs{postgres.NewDurableJobRepository(db), r, tn},
		jobs.AuditEntryHandler(postgres.NewAuditRepository(db), logger.NewNop()), 0, logger.NewNop())
	if _, err := c.Reconcile(context.Background()); err != nil {
		r.t.Fatalf("write entries: %v", err)
	}
}

// oneReport opens a report with one segment of one finding.
func (r *v2Rig) oneReport(tn v2Tenant) *ingestreport.Report {
	r.t.Helper()
	rep := r.open(tn, shared.NewID().String(), tn.segment("semgrep", true))
	r.put(tn, rep, 0, tn.segment("semgrep", true, v2Finding{rule: "a", assetRef: "repo"}))
	return rep
}

func (r *v2Rig) mustProcess(rep *ingestreport.Report) {
	r.t.Helper()
	if err := r.processOnce(rep.ID, 0); err != nil {
		r.t.Fatalf("process: %v", err)
	}
}

// newEntryRig applies reports without a command instead of holding them.
func newEntryRig(t *testing.T, repos *v2RigRepos) *v2Rig {
	t.Helper()
	return newV2RigRepos(t, ingest.DefaultBlindingGuard(), repos, nil)
}

func newFlakyEntryRig(t *testing.T, err error) (*v2Rig, *flakyFindings) {
	t.Helper()
	ff := &flakyFindings{err: err}
	return newEntryRig(t, &v2RigRepos{findings: func(p *postgres.FindingRepository) vulnerability.FindingRepository {
		ff.FindingRepository = p
		return ff
	}}), ff
}

// Scenario 1.
func TestIntakeEntry_StopBetweenWrites_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	rep := r.oneReport(tn)
	r.audit.err = errProcessGone
	r.audit.end.Store(1)
	r.mustProcess(rep)
	if n := r.countFindings(tn, ""); n != 1 {
		t.Fatalf("findings stored = %d, want 1", n)
	}
	if n := r.waitingEntries(tn); n != 1 {
		t.Fatalf("waiting entries after the stop = %d, want the one for an intake without an end", n)
	}
	// The job was not completed: it runs again.
	r.mustProcess(rep)
	r.writeEntries(tn)
	r.mustProcess(rep)
	r.anHourLater(tn)
	r.writeEntries(tn)
	if got := r.entries(tn); len(got) != 1 || got[0].Action != "ingest.completed" {
		t.Fatalf("entries = %+v, want one ingest.completed", got)
	}
	if n := r.waitingEntries(tn); n != 0 {
		t.Fatalf("%d entries still wait", n)
	}
}

// Scenario 2.
func TestIntakeEntry_NoEnd_DB(t *testing.T) {
	r, ff := newFlakyEntryRig(t, errDeadlock)
	tn := r.newTenant("semgrep")
	rep := r.oneReport(tn)
	ff.fails.Store(100)
	for range 3 {
		if err := r.processOnce(rep.ID, 0); !errors.Is(err, ingest.ErrRetryLater) {
			t.Fatalf("want ErrRetryLater, got %v", err)
		}
	}
	r.writeEntries(tn)
	if n := len(r.entries(tn)); n != 0 {
		t.Fatalf("%d entries before the hour passed", n)
	}
	r.anHourLater(tn)
	r.writeEntries(tn)
	got := r.entries(tn)
	if len(got) != 1 || got[0].Action != "ingest.failed" || got[0].Result != "failure" || got[0].Metadata["end_recorded"] != false {
		t.Fatalf("entries = %+v, want one that no end was recorded", got)
	}
	if !strings.Contains(got[0].Message, "within an hour") || !strings.Contains(got[0].Message, "may be stored") {
		t.Errorf("message %q", got[0].Message)
	}
}

// Scenario 3.
func TestIntakeEntry_EndsAfterAnHour_DB(t *testing.T) {
	r, ff := newFlakyEntryRig(t, errDeadlock)
	tn := r.newTenant("semgrep")
	rep := r.oneReport(tn)
	ff.fails.Store(1)
	if err := r.processOnce(rep.ID, 0); !errors.Is(err, ingest.ErrRetryLater) {
		t.Fatalf("want ErrRetryLater, got %v", err)
	}
	r.anHourLater(tn)
	r.writeEntries(tn)
	r.mustProcess(rep)
	r.anHourLater(tn)
	r.writeEntries(tn)
	got := r.entries(tn)
	if len(got) != 2 || got[0].Metadata["end_recorded"] != false || got[1].Action != "ingest.completed" {
		t.Fatalf("entries = %+v, want the first one and the end", got)
	}
}

// Scenario 1, the job runs again although it ended.
func TestIntakeEntry_RunAgainLeavesOne_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	rep := r.oneReport(tn)
	r.mustProcess(rep)
	r.mustProcess(rep) // the first entry still waits
	if n := r.waitingEntries(tn); n != 1 {
		t.Fatalf("waiting entries = %d, want 1", n)
	}
	r.writeEntries(tn)
	r.mustProcess(rep) // the first entry is written
	r.writeEntries(tn)
	got := r.entries(tn)
	if len(got) != 1 || got[0].Metadata["findings_created"] != float64(1) {
		t.Fatalf("entries = %+v, want the one of the first run", got)
	}
}

// Scenario 1, for a report without a receipt id (a CI run's upload, an imported
// file): the platform gives it a new id on every run.
func TestIntakeEntry_RunAgainWithoutReceiptLeavesOne_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	tid := tn.tenant
	run := func(job string) {
		t.Helper()
		ctx := ingest.WithQueueJob(context.Background(), job)
		// Two files in one job are two intakes.
		for _, rule := range []string{"a", "b"} {
			if _, err := r.svc.Ingest(ctx, &sensor.Sensor{TenantID: &tid, Status: sensor.SensorStatusActive},
				ingest.Input{Report: tn.segment("semgrep", true, v2Finding{rule: rule, assetRef: "repo"})}); err != nil {
				t.Fatal(err)
			}
		}
	}
	first := shared.NewID().String()
	run(first)
	run(first) // the first entries still wait
	r.writeEntries(tn)
	run(first) // the first entries are written
	r.writeEntries(tn)
	if n := r.countEntries(tn, "ingest.completed"); n != 2 {
		t.Fatalf("%d entries, want one per intake (2)", n)
	}
	run(shared.NewID().String())
	r.writeEntries(tn)
	if n := r.countEntries(tn, "ingest.completed"); n != 4 {
		t.Fatalf("%d entries after another upload, want 4", n)
	}
}

// Scenario 1: a file that fails before anything is stored keeps its place in
// the job, so the files after it keep their entries.
func TestIntakeEntry_KeepsItsPlaceInTheJob_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	tid := tn.tenant
	job := shared.NewID().String()
	for _, firstFails := range []bool{true, false, false} {
		ctx := ingest.WithQueueJob(context.Background(), job)
		for _, file := range []string{"first", "second"} {
			in := ingest.Input{Report: tn.segment("semgrep", true, v2Finding{rule: file, assetRef: "repo"})}
			fails := firstFails && file == "first"
			if fails {
				in.Report = nil
			}
			// The entry carries the sender's name: here the file's.
			_, err := r.svc.Ingest(ctx, &sensor.Sensor{TenantID: &tid, Name: file, Status: sensor.SensorStatusActive}, in)
			if (err != nil) != fails {
				t.Fatalf("%s: err = %v, want an error: %t", file, err, fails)
			}
		}
		r.writeEntries(tn)
	}
	got := map[any]int{}
	for _, e := range r.entries(tn) {
		if e.Action == "ingest.completed" {
			got[e.Metadata["sensor_name"]]++
		}
	}
	if len(got) != 2 || got["first"] != 1 || got["second"] != 1 {
		t.Fatalf("entries per file = %v, want one each", got)
	}
}

// Scenario 4.
func TestIntakeEntry_FailedThenCompleted_DB(t *testing.T) {
	for name, writeBetween := range map[string]bool{"first still waits": false, "first is written": true} {
		t.Run(name, func(t *testing.T) {
			r, ff := newFlakyEntryRig(t, &pq.Error{Code: "23514", Message: "check violation"})
			tn := r.newTenant("semgrep")
			rep := r.oneReport(tn)
			ff.fails.Store(100)
			r.mustProcess(rep)
			if writeBetween {
				r.writeEntries(tn)
			}
			ff.fails.Store(0)
			r.mustProcess(rep)
			r.writeEntries(tn)
			got := r.entries(tn)
			if len(got) != 2 || got[0].Action != "ingest.failed" || got[1].Action != "ingest.completed" {
				t.Fatalf("entries = %+v, want failed, then completed", got)
			}
		})
	}
}

// Scenario 5.
func TestIntakeEntry_SameFileTwice_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	r.mustProcess(r.oneReport(tn))
	r.mustProcess(r.oneReport(tn))
	// A file sent directly, twice under the same receipt id.
	for range 2 {
		tid := tn.tenant
		if _, err := r.svc.Ingest(context.Background(), &sensor.Sensor{TenantID: &tid, Status: sensor.SensorStatusActive},
			ingest.Input{Report: tn.segment("semgrep", true, v2Finding{rule: "a", assetRef: "repo"}), ReportID: "0192a3b4-0000-7000-8000-00000000000a"}); err != nil {
			t.Fatal(err)
		}
	}
	r.writeEntries(tn)
	if n := r.countEntries(tn, "ingest.completed"); n != 4 {
		t.Fatalf("%d entries, want one per intake (4)", n)
	}
}

// Scenario 5: what a sensor sends does not name the intake.
func TestIntakeEntry_SensorCannotMergeTwo_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	other := v2Tenant{tenant: tn.tenant, sensor: shared.NewID(), repo: tn.repo}
	if _, err := r.db.ExecContext(context.Background(), `INSERT INTO sensors (id, tenant_id, name, api_key_hash, api_key_prefix, status, type,
		reported_tools, reported_tool_names, reported_at)
		VALUES ($1, $2, 'second-sensor', $3, 'rda_test', 'active', 'worker', '[{"name":"semgrep","installed":true}]'::jsonb, '{semgrep}', NOW())`,
		other.sensor.String(), other.tenant.String(), "h-"+other.sensor.String()); err != nil {
		t.Fatal(err)
	}
	seg := tn.segment("semgrep", true, v2Finding{rule: "a", assetRef: "repo"})
	same := shared.NewID().String()
	for _, from := range []v2Tenant{tn, other} {
		rep := r.open(from, same, seg)
		r.put(from, rep, 0, seg)
		r.put(from, rep, 1, seg) // the same content again in another segment
		for seq := range 2 {
			if err := r.processOnce(rep.ID, seq); err != nil {
				t.Fatal(err)
			}
		}
	}
	r.writeEntries(tn)
	if n := r.countEntries(tn, "ingest.completed"); n != 4 {
		t.Fatalf("%d entries, want one per intake (4)", n)
	}
}

// Scenario 6.
func TestIntakeEntry_SlowDatabase_DB(t *testing.T) {
	t.Run("at the end the report is answered as usual", func(t *testing.T) {
		r := newEntryRig(t, nil)
		tn := r.newTenant("semgrep")
		r.audit.err = errSlowDatabase
		r.audit.end.Store(2)
		r.mustProcess(r.oneReport(tn))
		if n := r.countFindings(tn, ""); n != 1 {
			t.Fatalf("findings = %d, want 1", n)
		}
		if err := r.svc.WaitBackground(t.Context()); err != nil {
			t.Fatal(err)
		}
		r.writeEntries(tn)
		if got := r.entries(tn); len(got) != 1 || got[0].Action != "ingest.completed" {
			t.Fatalf("entries = %+v, want one ingest.completed", got)
		}
	})
	t.Run("before the start nothing is stored and the report runs again", func(t *testing.T) {
		r := newEntryRig(t, nil)
		tn := r.newTenant("semgrep")
		rep := r.oneReport(tn)
		r.audit.err = errSlowDatabase
		r.audit.begin.Store(1)
		if err := r.processOnce(rep.ID, 0); !errors.Is(err, ingest.ErrRetryLater) {
			t.Fatalf("want ErrRetryLater, got %v", err)
		}
		if a, f := r.countAssets(tn), r.countFindings(tn, ""); a != 0 || f != 0 {
			t.Fatalf("stored %d assets and %d findings, want none", a, f)
		}
		r.mustProcess(rep)
		r.writeEntries(tn)
		if n := r.countEntries(tn, "ingest.completed"); n != 1 {
			t.Fatalf("%d entries, want 1", n)
		}
	})
	t.Run("a queue that refuses for good never drops a report", func(t *testing.T) {
		r := newEntryRig(t, nil)
		tn := r.newTenant("semgrep")
		r.audit.err = errProcessGone
		r.audit.begin.Store(100)
		r.audit.end.Store(100)
		r.mustProcess(r.oneReport(tn))
		if n := r.countFindings(tn, ""); n != 1 {
			t.Fatalf("findings = %d, want 1", n)
		}
	})
}

// Scenario 10.
func TestIntakeEntry_ChainHeld_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	const reports = 16
	reps := make([]*ingestreport.Report, reports)
	for i := range reps {
		reps[i] = r.oneReport(tn)
	}
	hold, err := r.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback() }()
	if _, err := hold.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock(hashtext('audit_log_chain'), hashtext($1))`, tn.tenant.String()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, reports)
	for _, rep := range reps {
		wg.Go(func() { errs <- r.processOnce(rep.ID, 0) })
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("reports wait for the organization's audit chain")
	}
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("report: %v", err)
		}
	}
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	r.writeEntries(tn)
	if n := r.countEntries(tn, "ingest.completed"); n != reports {
		t.Fatalf("%d entries, want %d", n, reports)
	}
}

func TestIntakeEntry_KeepsActorAndTime_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	tid := tn.tenant
	ctx := auditapp.WithAPIKeyActor(context.Background(), "key-1", "oct_abc")
	before := time.Now()
	if _, err := r.svc.Ingest(ctx, &sensor.Sensor{TenantID: &tid, Status: sensor.SensorStatusActive},
		ingest.Input{Report: tn.segment("semgrep", true, v2Finding{rule: "a", assetRef: "repo"})}); err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	time.Sleep(50 * time.Millisecond)
	r.writeEntries(tn)
	got := r.entries(tn)
	if len(got) != 1 {
		t.Fatalf("entries = %+v, want 1", got)
	}
	e := got[0]
	if e.Metadata["api_key_id"] != "key-1" || e.Metadata["api_key_prefix"] != "oct_abc" || e.Metadata["auth_method"] != "api_key" {
		t.Errorf("the API key is missing: %v", e.Metadata)
	}
	if e.At.Before(before.Add(-time.Second)) || e.At.After(after.Add(time.Millisecond)) {
		t.Errorf("time %s, want that of the event (%s to %s)", e.At, before, after)
	}
}

func (r *v2Rig) heldItems(tn v2Tenant) (pending, claimed int) {
	r.t.Helper()
	if err := r.db.QueryRowContext(context.Background(), `
		SELECT count(*) FILTER (WHERE status = 'pending' AND payload IS NOT NULL), count(*) FILTER (WHERE applying_at IS NOT NULL)
		FROM sensor_result_quarantine WHERE tenant_id = $1`, tn.tenant.String()).Scan(&pending, &claimed); err != nil {
		r.t.Fatal(err)
	}
	return pending, claimed
}

func (r *v2Rig) hold(tn v2Tenant) shared.ID {
	r.t.Helper()
	raw, err := json.Marshal(tn.segment("semgrep", true, v2Finding{rule: "held", assetRef: "repo"}))
	if err != nil {
		r.t.Fatal(err)
	}
	item := &sensorresult.Item{ID: shared.NewID(), TenantID: tn.tenant, SensorID: tn.sensor, SensorType: "worker",
		Protocol: sensorresult.ProtocolV2, Route: "test", ReportID: shared.NewID().String(), ToolName: "semgrep",
		Reason: sensorresult.ReasonNoCommand, Payload: raw, AssetsCount: 1, FindingsCount: 1}
	if err := postgres.NewSensorResultRepository(&postgres.DB{DB: r.db}).Create(context.Background(), item, sensorresult.DefaultLimits()); err != nil {
		r.t.Fatal(err)
	}
	return item.ID
}

func (r *v2Rig) person() (shared.ID, auditapp.AuditContext) {
	r.t.Helper()
	id := shared.NewID()
	email := "person-" + id.String()[24:] + "@example.com"
	if _, err := r.db.ExecContext(context.Background(), `INSERT INTO users (id, email, name) VALUES ($1, $2, 'Person')`, id.String(), email); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _, _ = r.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id.String()) })
	return id, auditapp.AuditContext{ActorID: id.String(), ActorEmail: email, ActorIP: "192.0.2.7"}
}

// Scenario 8.
func TestQuarantineDecision_WithItsAuditEntry_DB(t *testing.T) {
	r, _ := newBindingV2Rig(t)
	tn := r.newTenant("semgrep")
	by, actx := r.person()
	ctx := context.Background()
	// Discarding goes with its entry. Accepting stores the report first; the
	// item and the entry of its acceptance go together.
	decide := map[string]func(shared.ID) error{
		"sensor.results_discarded": func(id shared.ID) error { return r.svc.DiscardQuarantined(ctx, actx, tn.tenant, id, by) },
		"sensor.results_accepted": func(id shared.ID) error {
			_, err := r.svc.AcceptQuarantined(ctx, actx, tn.tenant, id, by)
			return err
		},
	}
	for action, do := range decide {
		id := r.hold(tn)
		t.Run(action+" cannot be recorded", func(t *testing.T) {
			testdb.InjectFault(t, ctx, "audit_logs", "INSERT", "tenant_id", tn.tenant.String())
			if err := do(id); err == nil {
				t.Fatal("the decision was answered as done")
			}
			if pending, claimed := r.heldItems(tn); pending != 1 || claimed != 0 {
				t.Fatalf("pending %d, claimed %d: want the report still held and free", pending, claimed)
			}
		})
		t.Run(action, func(t *testing.T) {
			if err := do(id); err != nil {
				t.Fatal(err)
			}
			if pending, _ := r.heldItems(tn); pending != 0 {
				t.Fatal("the report is still held")
			}
			found := false
			for _, e := range r.entries(tn) {
				if e.Action == action && e.Result == "success" {
					found = e.Email == actx.ActorEmail && e.HasActor && e.Metadata["quarantine_id"] == id.String()
				}
			}
			if !found {
				t.Fatalf("no entry %s that names the person: %+v", action, r.entries(tn))
			}
		})
	}
}

// decisions returns the entries with this action, by result.
func (r *v2Rig) decisions(tn v2Tenant, action string) map[string][]auditEntryRow {
	r.t.Helper()
	out := map[string][]auditEntryRow{}
	for _, e := range r.entries(tn) {
		if e.Action == action {
			out[e.Result] = append(out[e.Result], e)
		}
	}
	return out
}

// traces counts what applying a report leaves on the organization's findings.
func (r *v2Rig) traces(tn v2Tenant) map[string]int {
	r.t.Helper()
	out := map[string]int{}
	for _, table := range []string{"findings", "assets", "finding_activities", "finding_comments", "ticket_links", "ingest_receipts"} {
		var n int
		if err := r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM `+table+` WHERE tenant_id = $1`, tn.tenant.String()).Scan(&n); err != nil { //nolint:gosec // names above
			r.t.Fatalf("%s: %v", table, err)
		}
		out[table] = n
	}
	return out
}

// closeByPerson closes the organization's findings as a person does.
func (r *v2Rig) closeByPerson(tn v2Tenant, by shared.ID) {
	r.t.Helper()
	if _, err := r.db.ExecContext(context.Background(), `UPDATE findings SET status = 'resolved', resolution = 'fixed', resolved_at = clock_timestamp(),
		resolved_by = $2 WHERE tenant_id = $1`, tn.tenant.String(), by.String()); err != nil {
		r.t.Fatal(err)
	}
}

// Scenario 9: the report is stored, its acceptance cannot be recorded; what
// happens to the item afterwards changes nothing that was stored.
func TestQuarantineAccept_AgainIsHarmless_DB(t *testing.T) {
	r, results := newBindingV2Rig(t)
	ctx := context.Background()
	first, firstCtx := r.person()
	second, secondCtx := r.person()
	stuck := func(t *testing.T, tn v2Tenant) shared.ID {
		t.Helper()
		id := r.hold(tn)
		t.Run("stored, not closed", func(t *testing.T) {
			testdb.InjectFault(t, ctx, "audit_logs", "INSERT", "tenant_id", tn.tenant.String())
			if _, err := r.svc.AcceptQuarantined(ctx, firstCtx, tn.tenant, id, first); !errors.Is(err, ingest.ErrAppliedNotAccepted) {
				t.Fatalf("want ErrAppliedNotAccepted, got %v", err)
			}
		})
		if n := r.countFindings(tn, ""); n != 1 {
			t.Fatalf("findings = %d, want the report stored", n)
		}
		item, err := results.Get(ctx, tn.tenant, id)
		if err != nil || item.Status != sensorresult.StatusPending || item.Applied() != sensorresult.AppliedYes {
			t.Fatalf("item %+v (%v): want held, and known to be stored", item, err)
		}
		r.closeByPerson(tn, second)
		return id
	}

	t.Run("accepted by another person", func(t *testing.T) {
		tn := r.newTenant("semgrep")
		id := stuck(t, tn)
		before := r.traces(tn)
		out, err := r.svc.AcceptQuarantined(ctx, secondCtx, tn.tenant, id, second)
		if err != nil {
			t.Fatal(err)
		}
		if out.FindingsCreated != 1 {
			t.Errorf("answer %+v, want what the first accept stored", out)
		}
		if after := r.traces(tn); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Errorf("the second accept changed something: before %v, after %v", before, after)
		}
		if n := r.countFindings(tn, "resolved"); n != 1 {
			t.Error("a finding somebody closed in between is open again")
		}
		r.writeEntries(tn)
		got := r.decisions(tn, "sensor.results_accepted")
		if len(got["success"]) != 1 || got["success"][0].Email != secondCtx.ActorEmail {
			t.Errorf("entries of the accept = %+v, want one that names the second person", got["success"])
		}
		if len(got["failure"]) != 1 || got["failure"][0].Email != firstCtx.ActorEmail {
			t.Errorf("entries of the try before = %+v, want one that names the first person", got["failure"])
		}
		if n := r.countEntries(tn, "ingest.completed"); n != 1 {
			t.Errorf("%d intakes recorded, want 1", n)
		}
	})
	t.Run("discarded by another person", func(t *testing.T) {
		tn := r.newTenant("semgrep")
		id := stuck(t, tn)
		if err := r.svc.DiscardQuarantined(ctx, secondCtx, tn.tenant, id, second); err != nil {
			t.Fatal(err)
		}
		if n := r.countFindings(tn, ""); n != 1 {
			t.Errorf("findings = %d, want what was stored", n)
		}
		got := r.decisions(tn, "sensor.results_discarded")["success"]
		if len(got) != 1 || got[0].Metadata["applied"] != "yes" || !strings.Contains(got[0].Message, "already stored") {
			t.Errorf("entry = %+v, want it to say that the report was stored", got)
		}
		if item, err := results.Get(ctx, tn.tenant, id); err != nil || item.Applied() != sensorresult.AppliedYes {
			t.Errorf("item %+v (%v): want it still known to be stored", item, err)
		}
	})
	// The server stopped inside the first accept: how much is stored is unknown.
	t.Run("the first accept did not finish", func(t *testing.T) {
		tn := r.newTenant("semgrep")
		id := stuck(t, tn)
		if _, err := r.db.ExecContext(context.Background(), `UPDATE sensor_result_quarantine SET result = result - 'applied' WHERE id = $1`, id.String()); err != nil {
			t.Fatal(err)
		}
		if item, err := results.Get(ctx, tn.tenant, id); err != nil || item.Applied() != sensorresult.AppliedPossibly {
			t.Fatalf("item %+v (%v): want possibly stored", item, err)
		}
		before := r.traces(tn)
		if _, err := r.svc.AcceptQuarantined(ctx, secondCtx, tn.tenant, id, second); err != nil {
			t.Fatal(err)
		}
		after := r.traces(tn)
		if after["findings"] != before["findings"] || after["assets"] != before["assets"] || after["finding_comments"] != before["finding_comments"] ||
			after["ticket_links"] != before["ticket_links"] {
			t.Errorf("stored twice: before %v, after %v", before, after)
		}
		if n := r.countFindings(tn, "resolved"); n != 1 {
			t.Error("a finding closed after the first accept is open again")
		}
	})
}

func TestResultPolicy_WithItsAuditEntry_DB(t *testing.T) {
	r, results := newBindingV2Rig(t)
	tn := r.newTenant("semgrep")
	by, actx := r.person()
	ctx := context.Background()
	save := func() error {
		_, err := r.svc.UpdateResultPolicy(ctx, actx, tn.tenant, sensorresult.ModeQuarantine, false, by)
		return err
	}
	t.Run("cannot be recorded", func(t *testing.T) {
		testdb.InjectFault(t, ctx, "audit_logs", "INSERT", "tenant_id", tn.tenant.String())
		if err := save(); err == nil {
			t.Fatal("the change was answered as done")
		}
		if p, err := results.GetPolicy(ctx, tn.tenant); err != nil || p.Stored {
			t.Fatalf("policy stored without its entry: %+v %v", p, err)
		}
	})
	if err := save(); err != nil {
		t.Fatal(err)
	}
	if got := r.entries(tn); len(got) != 1 || got[0].Email != actx.ActorEmail {
		t.Fatalf("entries = %+v, want one that names the person", got)
	}
}

// Scenario 1 for a report without a job: held, with its entry.
func TestHeldReport_EntrySurvivesAStop_DB(t *testing.T) {
	r, _ := newBindingV2Rig(t)
	tn := r.newTenant("semgrep")
	// Its entry cannot be queued: it is not held either.
	t.Run("both or neither", func(t *testing.T) {
		testdb.InjectFault(t, context.Background(), "durable_jobs", "INSERT", "tenant_id", tn.tenant.String())
		if err := r.processOnce(r.oneReport(tn).ID, 0); err == nil {
			t.Fatal("held without its entry")
		}
		if pending, _ := r.heldItems(tn); pending != 0 {
			t.Fatalf("%d reports held without an entry", pending)
		}
	})
	rep := r.oneReport(tn)
	r.mustProcess(rep)
	if pending, _ := r.heldItems(tn); pending != 1 {
		t.Fatalf("held = %d, want 1", pending)
	}
	r.mustProcess(rep) // runs again: the same item, the same entry
	r.writeEntries(tn)
	if got := r.entries(tn); len(got) != 1 || got[0].Action != "sensor.results_quarantined" || got[0].Metadata["quarantine_id"] == "" {
		t.Fatalf("entries = %+v, want one for the held report", got)
	}
}

func TestLateReport_EntrySurvivesAStop_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	rep := r.oneReport(tn)
	entry, err := audit.NewAuditLog(audit.ActionSensorLateResultsApplied, audit.ResourceTypeSensor, tn.sensor.String(), audit.ResultSuccess)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := audit.EncodeEntry(entry, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := durablejob.WithEnqueue(context.Background(), durablejob.Job{Kind: durablejob.KindAuditEntry, TenantID: tn.tenant, SubjectID: entry.ID(), Payload: payload})
	t.Run("both or neither", func(t *testing.T) {
		testdb.InjectFault(t, context.Background(), "durable_jobs", "INSERT", "tenant_id", tn.tenant.String())
		if err := r.reports.Finish(ctx, rep.ID, protov2.StateCompleted, 0, ""); err == nil {
			t.Fatal("finished without its entry")
		}
		if st := r.status(rep); st.State == protov2.StateCompleted {
			t.Fatal("the report is completed without its entry")
		}
	})
	if err := r.reports.Finish(ctx, rep.ID, protov2.StateCompleted, 0, ""); err != nil {
		t.Fatal(err)
	}
	r.writeEntries(tn)
	if n := r.countEntries(tn, "sensor.late_results_applied"); n != 1 {
		t.Fatalf("%d entries, want 1", n)
	}
}

// Findings a covered run no longer reports are closed with their entry.
func TestClosedFindings_EntryWithTheChange_DB(t *testing.T) {
	r, _ := newBindingV2Rig(t)
	tn := r.newTenant("semgrep")
	send := func(rules ...string) {
		t.Helper()
		cmd := r.runCommand(tn, "semgrep", "", "completed", 0)
		fs := make([]v2Finding, 0, len(rules))
		for _, rule := range rules {
			fs = append(fs, v2Finding{rule: rule, assetRef: "repo"})
		}
		r.sendWhole(tn, r.openAs(tn, shared.NewID().String(), "worker", &cmd, tn.segment("semgrep", true)), tn.segment("semgrep", true, fs...))
	}
	send("a", "b", "c", "gone")
	t.Run("both or neither", func(t *testing.T) {
		testdb.InjectFault(t, context.Background(), "durable_jobs", "INSERT", "tenant_id", tn.tenant.String())
		send("a", "b", "c")
		if n := r.countFindings(tn, "resolved"); n != 0 {
			t.Fatalf("%d findings closed without an entry", n)
		}
	})
	send("a", "b", "c")
	if n := r.countFindings(tn, "resolved"); n != 1 {
		t.Fatalf("closed = %d, want 1", n)
	}
	r.writeEntries(tn)
	var closed string
	if err := r.db.QueryRowContext(context.Background(), `SELECT id FROM findings WHERE tenant_id = $1 AND status = 'resolved'`, tn.tenant.String()).Scan(&closed); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range r.entries(tn) {
		if e.Action == string(audit.ActionIngestCoverageAutoResolved) {
			n++
			if ids, _ := e.Metadata["finding_ids"].([]any); len(ids) != 1 || ids[0] != closed {
				t.Errorf("the entry lists %v, want %s", e.Metadata["finding_ids"], closed)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d entries for the closing, want 1", n)
	}
}

func TestDroppedReport_EntryFirst_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	rep := r.oneReport(tn)
	if _, err := r.db.ExecContext(context.Background(), `UPDATE sensors SET status = 'revoked' WHERE id = $1`, tn.sensor.String()); err != nil {
		t.Fatal(err)
	}
	r.audit.err = errSlowDatabase
	r.audit.begin.Store(1)
	var perm *ingestjob.PermanentError
	if err := r.processOnce(rep.ID, 0); err == nil || errors.As(err, &perm) {
		t.Fatalf("want the job to run again, got %v", err)
	}
	if st := r.status(rep); st.State == protov2.StateFailed {
		t.Fatal("the report failed before its entry was queued")
	}
	for range 2 {
		if err := r.processOnce(rep.ID, 0); !errors.As(err, &perm) {
			t.Fatalf("want the report dropped, got %v", err)
		}
	}
	r.writeEntries(tn)
	if got := r.entries(tn); len(got) != 1 || got[0].Action != "ingest.failed" || got[0].Result != "denied" {
		t.Fatalf("entries = %+v, want one that the report was dropped", got)
	}
}

func (r *v2Rig) queueRaw(tn v2Tenant, subject shared.ID, payload string) {
	r.t.Helper()
	if err := r.audit.DurableJobRepository.Enqueue(context.Background(), 0,
		durablejob.Job{Kind: durablejob.KindAuditEntry, TenantID: tn.tenant, SubjectID: subject, Payload: payload}); err != nil {
		r.t.Fatal(err)
	}
}

// Scenario 7.
func TestAuditEntry_RefusedContentDoesNotHoldUpOthers_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	at := time.Now().UTC().Format(time.RFC3339Nano)
	raw := func(id shared.ID, resource, message, meta string) string {
		return `{"id":"` + id.String() + `","action":"ingest.completed","resource_type":"ingest","resource_id":"` + resource +
			`","result":"success","severity":"low","message":"` + message + `","metadata":` + meta + `,"at":"` + at + `"}`
	}
	nul, long, broken, good := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	r.queueRaw(tn, nul, raw(nul, "nul", "m", `{"path":"a\u0000b"}`))
	r.queueRaw(tn, long, raw(long, "long"+strings.Repeat("x", 300), "m", `{}`))
	r.queueRaw(tn, broken, `{"id":`)
	r.queueRaw(tn, good, raw(good, "good", "as usual", `{"path":"a"}`))
	r.writeEntries(tn)
	if n := r.waitingEntries(tn); n != 0 {
		t.Fatalf("%d entries still wait", n)
	}
	got := r.entries(tn)
	if len(got) != 4 {
		t.Fatalf("%d entries, want 4: %+v", len(got), got)
	}
	short := 0
	for _, e := range got {
		switch {
		case e.Resource == "good":
			if e.Message != "as usual" || e.Metadata["shortened"] != nil {
				t.Errorf("the good entry changed: %+v", e)
			}
		case e.Metadata["shortened"] == true:
			short++
		default:
			t.Errorf("neither whole nor shortened: %+v", e)
		}
	}
	if short != 3 {
		t.Errorf("%d short entries, want 3", short)
	}
	// What the service queues is storable: nothing has to be shortened.
	entry, err := audit.NewAuditLog(audit.ActionIngestCompleted, audit.ResourceTypeIngest, strings.Repeat("é", 400)+"\x00", audit.ResultSuccess)
	if err != nil {
		t.Fatal(err)
	}
	entry.WithTenantID(tn.tenant).WithResourceName("a\x00b"+strings.Repeat("x", 600)).WithMetadata("errors", []string{"bad\x00byte", "\xff"})
	payload, err := audit.EncodeEntry(entry, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.queueRaw(tn, entry.ID(), payload)
	r.writeEntries(tn)
	got = r.entries(tn)
	if len(got) != 5 {
		t.Fatalf("%d entries, want 5", len(got))
	}
	for _, e := range got {
		if strings.HasPrefix(e.Resource, "é") && e.Metadata["shortened"] == nil && fmt.Sprint(e.Metadata["errors"]) == "[bad\uFFFDbyte \uFFFD]" {
			return
		}
	}
	t.Errorf("the entry with characters the database cannot store is not whole: %+v", got)
}

// Scenario 7: the person was deleted before the entry was written.
func TestAuditEntry_DeletedActor_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn := r.newTenant("semgrep")
	entry, err := audit.NewAuditLog(audit.ActionIngestCompleted, audit.ResourceTypeIngest, "r", audit.ResultSuccess)
	if err != nil {
		t.Fatal(err)
	}
	gone := shared.NewID()
	entry.WithActor(gone, "gone@example.com").WithMetadata("api_key_id", "deleted-key")
	payload, err := audit.EncodeEntry(entry, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.queueRaw(tn, entry.ID(), payload)
	r.writeEntries(tn)
	got := r.entries(tn)
	if len(got) != 1 || !got[0].HasActor || got[0].Email != "gone@example.com" || got[0].Metadata["api_key_id"] != "deleted-key" || got[0].Metadata["shortened"] != nil {
		t.Fatalf("entries = %+v, want the whole entry with the account id and the address", got)
	}
}

// The organization of an entry is the job row's.
func TestAuditEntry_WrittenForItsOwnOrganizationOnly_DB(t *testing.T) {
	r := newEntryRig(t, nil)
	tn, other := r.newTenant("semgrep"), r.newTenant("semgrep")
	id := shared.NewID()
	r.queueRaw(tn, id, `{"id":"`+shared.NewID().String()+`","tenant_id":"`+other.tenant.String()+`","action":"ingest.completed","resource_type":"ingest",
		"result":"success","severity":"low","at":"2026-12-26T10:00:00Z","label":{"TenantID":"`+other.tenant.String()+`","Kind":"api_key","Name":"x","Ref":"y"}}`)
	r.writeEntries(tn)
	if a, b := r.entries(tn), r.entries(other); len(a) != 1 || len(b) != 0 || a[0].Metadata["via_label"] != nil {
		t.Fatalf("own %+v, other %+v", a, b)
	}
}

// Rollback: the worker of an older version leaves a kind it does not know as
// it is, also after the down migration.
func TestAuditEntryJob_OlderVersionLeavesIt_DB(t *testing.T) {
	dir := "../../migrations"
	db := testdb.PrivateDatabase(t, "auditentry", dir)
	repo := postgres.NewDurableJobRepository(&postgres.DB{DB: db})
	tenant, id := shared.NewID(), shared.NewID()
	if _, err := db.ExecContext(context.Background(), `INSERT INTO tenants (id, name, slug) VALUES ($1, 'older', 'older')`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	if err := repo.Enqueue(t.Context(), 0, durablejob.Job{Kind: durablejob.KindAuditEntry, TenantID: tenant, SubjectID: id, Payload: `{}`}); err != nil {
		t.Fatal(err)
	}
	older := func(name string) {
		t.Helper()
		handlers := map[durablejob.Kind]controller.DurableJobHandler{}
		for _, k := range []durablejob.Kind{durablejob.KindJiraStatusSync, durablejob.KindGitHubStatusSync, durablejob.KindInvitationEmail, durablejob.KindCIRejudge} {
			handlers[k] = func(context.Context, durablejob.Claimed) error { return errors.New("not for this worker") }
		}
		if _, err := controller.NewDurableJobsController(repo, handlers, 0, logger.NewNop()).Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		var status, payload string
		var attempts int
		if err := db.QueryRowContext(context.Background(), `SELECT status, attempts, payload FROM durable_jobs WHERE subject_id = $1`, id.String()).Scan(&status, &attempts, &payload); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if status != "pending" || attempts != 0 || payload != `{}` {
			t.Fatalf("%s: status %s, attempts %d, payload %q; want it untouched", name, status, attempts, payload)
		}
	}
	older("same schema")
	v := testdb.MigrationVersion(t, dir, "audit_entry_jobs")
	testdb.Migrate(t, db, dir, v, v, true)
	older("after the down migration")
	testdb.Migrate(t, db, dir, v, v, false)
	older("after the next upgrade")
}
