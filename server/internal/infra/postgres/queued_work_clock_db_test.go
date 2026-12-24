package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Queued work written while the server clock ran three hours ahead, after the
// clock was set back: waiting work is due at once, a real wait is kept, and
// running work gets one full lease again before another worker may take it.

func TestIngestQueue_AfterTheClockWasSetBack_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	tenant := newIngestJobTestTenant(t, db)
	repo := NewIngestJobRepository(&DB{DB: db})
	repo.SetMaxRunningPerTenant(100)
	ahead := enqueueRouted(t, repo, tenant, "clock-ahead", ingestjob.LaneBulk, "")
	waits := enqueueRouted(t, repo, tenant, "clock-waits", ingestjob.LaneBulk, "")
	runs := enqueueRouted(t, repo, tenant, "clock-runs", ingestjob.LaneBulk, "")
	attempt := processing(t, db, runs.ID())
	mustExec(t, db, `UPDATE ingest_jobs SET available_at = NOW() + interval '3 hours', updated_at = NOW() + interval '3 hours' WHERE id = $1`, ahead.ID().String())
	mustExec(t, db, `UPDATE ingest_jobs SET available_at = NOW() + interval '10 minutes', updated_at = NOW() WHERE id = $1`, waits.ID().String())
	mustExec(t, db, `UPDATE ingest_jobs SET locked_at = NOW() + interval '3 hours', updated_at = NOW() + interval '3 hours' WHERE id = $1`, runs.ID().String())

	status := func(j *ingestjob.Job) ingestjob.Status {
		t.Helper()
		got, err := repo.GetByID(ctx, tenant, j.ID())
		if err != nil {
			t.Fatal(err)
		}
		return got.Status()
	}
	if _, _, err := repo.ReleaseStale(ctx, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ClaimBatch(ctx, "w", 100); err != nil {
		t.Fatal(err)
	}
	if status(ahead) != ingestjob.StatusProcessing {
		t.Error("a job queued while the clock was ahead still waits")
	}
	if status(waits) != ingestjob.StatusPending {
		t.Error("a real retry delay was cut short")
	}
	// The worker may be alive: it keeps the job and its lease starts now.
	if status(runs) != ingestjob.StatusProcessing {
		t.Fatal("a running job was given to another worker")
	}
	mustExec(t, db, `UPDATE ingest_jobs SET locked_at = locked_at - interval '6 minutes' WHERE id = $1`, runs.ID().String())
	if _, _, err := repo.ReleaseStale(ctx, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if status(runs) != ingestjob.StatusPending {
		t.Error("the job of a dead worker waits until the clock reaches the stored time")
	}
	if err := repo.Complete(ctx, tenant, runs.ID(), attempt, []byte(`{}`)); err == nil {
		t.Error("the first worker wrote after its lease was gone")
	}
}

// Reports of one source are applied in the order they were written, also when
// they were written while the clock ran ahead: a real job first, then the ones
// from the future, whether they lie inside the clock tolerance or beyond it.
func TestIngestQueue_KeepsTheOrderAfterTheClockWasSetBack_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	tenant := newIngestJobTestTenant(t, db)
	repo := NewIngestJobRepository(&DB{DB: db})
	scope := ingestjob.ScopeKey(tenant, "repo", shared.NewID().String())
	// Queued in another order than they were written.
	written := map[string]string{"third": "8 minutes", "fourth": "9 minutes", "second": "4 minutes", "fifth": "10 minutes", "first": "-1 minute"}
	for _, name := range []string{"fifth", "third", "first", "fourth", "second"} {
		j := enqueueRouted(t, repo, tenant, name, ingestjob.LaneBulk, scope)
		mustExec(t, db, `UPDATE ingest_jobs SET available_at = NOW() + $2::interval, updated_at = NOW() + $2::interval, created_at = NOW() + $2::interval WHERE id = $1`, j.ID().String(), written[name])
	}
	if _, _, err := repo.ReleaseStale(ctx, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"first", "second", "third", "fourth", "fifth"} {
		jobs, err := repo.ClaimBatch(ctx, "w", 100)
		if err != nil {
			t.Fatal(err)
		}
		var mine []*ingestjob.Job
		for _, j := range jobs {
			if j.TenantID() == tenant {
				mine = append(mine, j)
			}
		}
		if len(mine) != 1 || mine[0].ReportID() != want {
			got := make([]string, 0, len(mine))
			for _, j := range mine {
				got = append(got, j.ReportID())
			}
			t.Fatalf("claimed %v, want %s", got, want)
		}
		if err := repo.Complete(ctx, tenant, mine[0].ID(), mine[0].Attempts(), []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOutbox_AfterTheClockWasSetBack_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewOutboxRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	// The table stamps updated_at on every UPDATE: the rows are inserted.
	add := func(status, scheduled, locked, updated string) outbox.ID {
		t.Helper()
		id := shared.NewID()
		mustExec(t, db, `INSERT INTO notification_outbox (id, tenant_id, event_type, title, severity, status, scheduled_at, locked_at, created_at, updated_at)
			VALUES ($1, $2, 'new_finding', 't', 'high', $3, NOW() + $4::interval, NOW() + $5::interval, NOW(), NOW() + $6::interval)`,
			id.String(), tenant.String(), status, scheduled, nullableString(locked), updated)
		return id
	}
	ahead := add("pending", "3 hours", "", "3 hours")
	waits := add("pending", "24 hours", "", "0")
	runs := add("processing", "0", "3 hours", "3 hours")
	status := func(id outbox.ID) outbox.OutboxStatus {
		t.Helper()
		o, err := repo.GetByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return o.Status()
	}
	if _, err := repo.UnlockStale(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.FetchPendingBatch(ctx, "w", 100); err != nil {
		t.Fatal(err)
	}
	if status(ahead) != outbox.OutboxStatusProcessing {
		t.Error("a notification queued while the clock was ahead still waits")
	}
	if status(waits) != outbox.OutboxStatusPending {
		t.Error("the longest retry delay was cut short")
	}
	if status(runs) != outbox.OutboxStatusProcessing {
		t.Fatal("a notification being sent was given to another worker")
	}
	mustExec(t, db, `UPDATE notification_outbox SET locked_at = locked_at - interval '11 minutes' WHERE id = $1`, runs.String())
	if _, err := repo.UnlockStale(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if status(runs) != outbox.OutboxStatusPending {
		t.Error("the notification of a dead worker waits until the clock reaches the stored time")
	}
}

func TestDurableJobs_AfterTheClockWasSetBack_DB(t *testing.T) {
	ctx := context.Background()
	db := &DB{DB: openGroupsDB(t)}
	store := NewDurableJobRepository(db)
	tenant := seedTestTenant(ctx, t, db.DB)
	add := func(status string, attempts int, created, next, locked string) string {
		t.Helper()
		id := shared.NewID().String()
		mustExec(t, db.DB, `INSERT INTO durable_jobs (id, tenant_id, kind, subject_id, status, attempts, created_at, next_attempt_at, locked_until)
			VALUES ($1, $2, 'jira_status_sync', $3, $4, $5, NOW() + $6::interval, NOW() + $7::interval, NOW() + $8::interval)`,
			id, tenant.String(), shared.NewID().String(), status, attempts, created, next, nullableString(locked))
		return id
	}
	queued := add("pending", 0, "30 minutes", "30 minutes", "")
	retried := add("pending", 3, "0", "3 hours", "")
	waits := add("pending", 7, "-1 day", "1 hour", "")
	delayed := add("pending", 0, "0", "5 minutes", "")
	runs := add("processing", 1, "0", "0", "3 hours")

	const lease = 2 * time.Minute
	claim := func() map[string]bool {
		t.Helper()
		jobs, err := store.Claim(ctx, []durablejob.Kind{durablejob.KindJiraStatusSync}, 1000, lease)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, j := range jobs {
			got[j.ID.String()] = true
		}
		return got
	}
	got := claim()
	if !got[queued] || !got[retried] {
		t.Errorf("work written while the clock was ahead still waits: new claimed %v, retry claimed %v", got[queued], got[retried])
	}
	if got[waits] || got[delayed] {
		t.Errorf("a real delay was cut short: longest retry %v, delayed job %v", got[waits], got[delayed])
	}
	if got[runs] {
		t.Fatal("a running job was given to another worker")
	}
	mustExec(t, db.DB, `UPDATE durable_jobs SET locked_until = locked_until - interval '3 minutes' WHERE id = $1`, runs)
	if !claim()[runs] {
		t.Error("the job of a dead worker waits until the clock reaches the stored time")
	}
}

// A subject that changes again after the clock was set back keeps the new
// delay: the job is written now.
func TestDurableJobs_RequeuedAfterTheClockWasSetBack_DB(t *testing.T) {
	ctx := context.Background()
	db := &DB{DB: openGroupsDB(t)}
	store := NewDurableJobRepository(db)
	job := durablejob.Job{Kind: durablejob.KindJiraStatusSync, TenantID: seedTestTenant(ctx, t, db.DB), SubjectID: shared.NewID()}
	mustExec(t, db.DB, `INSERT INTO durable_jobs (tenant_id, kind, subject_id, created_at, next_attempt_at)
		VALUES ($1, $2, $3, NOW() + interval '3 hours', NOW() + interval '3 hours')`, job.TenantID.String(), string(job.Kind), job.SubjectID.String())
	if err := store.Enqueue(ctx, 5*time.Minute, job); err != nil {
		t.Fatal(err)
	}
	jobs, err := store.Claim(ctx, []durablejob.Kind{job.Kind}, 1000, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range jobs {
		if j.SubjectID == job.SubjectID {
			t.Fatal("the new delay was cut short")
		}
	}
}

// A delay longer than the longest one is refused, not cut short: Claim would
// take such a job for one written while the clock ran ahead.
func TestDurableJobs_TooLongDelayIsRefused_DB(t *testing.T) {
	ctx := context.Background()
	db := &DB{DB: openGroupsDB(t)}
	store := NewDurableJobRepository(db)
	job := durablejob.Job{Kind: durablejob.KindJiraStatusSync, TenantID: seedTestTenant(ctx, t, db.DB), SubjectID: shared.NewID()}
	queued := func() (n int) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM durable_jobs WHERE subject_id = $1`, job.SubjectID.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := store.Enqueue(ctx, durablejob.MaxDelay+time.Second, job); err == nil || queued() != 0 {
		t.Errorf("a delay above the limit: err = %v, %d jobs queued; want an error and none", err, queued())
	}
	if err := store.Enqueue(ctx, durablejob.MaxDelay, job); err != nil || queued() != 1 {
		t.Errorf("the longest delay: err = %v, %d jobs queued; want one", err, queued())
	}
}
