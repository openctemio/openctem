package scan_test

// The scan scheduler against a real database: several replicas, crashes,
// a backlog, failing scans and fairness (docs/architecture/scan-lifecycle.md,
// "Scheduling an occurrence").

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/lib/pq"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// schedWorld is one private database; every subtest starts with no scans.
type schedWorld struct {
	t     *testing.T
	db    *sql.DB
	scans *postgres.ScanRepository
	runs  *postgres.ScanRunRepository

	mu     sync.Mutex
	starts []scanapp.TriggerScanExecInput
}

func (w *schedWorld) exec(q string, args ...any) {
	w.t.Helper()
	if _, err := w.db.ExecContext(context.Background(), q, args...); err != nil {
		w.t.Fatalf("%.60s: %v", q, err)
	}
}

func (w *schedWorld) tenant() shared.ID {
	w.t.Helper()
	id := shared.NewID()
	w.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'scheduler', $2)`, id.String(), "sched-"+id.String())
	return id
}

// hourly adds an active scan that runs every hour and is due at due.
func (w *schedWorld) hourly(tenantID shared.ID, due time.Time) shared.ID {
	w.t.Helper()
	id := shared.NewID()
	w.exec(`INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, targets, schedule_type, schedule_cron, schedule_timezone, next_run_at, status)
		VALUES ($1, $2, $3, 'single', 'nuclei', ARRAY['example.com'], 'crontab', '0 * * * *', 'UTC', $4, 'active')`,
		id.String(), tenantID.String(), "scan "+id.String(), due)
	return id
}

// watched makes a scheduler look as if it had been running for d.
func (w *schedWorld) watched(d time.Duration) {
	w.t.Helper()
	w.exec(`INSERT INTO controller_leases (name, holder, epoch, expires_at, acquired_at)
		VALUES ('scan-schedule-watch', 'test', 1, NOW() + interval '5 minutes', NOW() - make_interval(secs => $1))
		ON CONFLICT (name) DO UPDATE SET expires_at = EXCLUDED.expires_at, acquired_at = EXCLUDED.acquired_at`, d.Seconds())
}

// expire lets every claim and retry delay run out.
func (w *schedWorld) expire() {
	w.t.Helper()
	w.exec(`UPDATE scans SET schedule_claim_until = NOW() - interval '1 second' WHERE schedule_claim_until IS NOT NULL`)
}

func (w *schedWorld) scheduler(workers int, start scanapp.StartForTest) *scanapp.ScanScheduler {
	return scanapp.NewSchedulerForTest(w.scans, w.scans, w.runs, workers, 5*time.Second, start)
}

// start is a healthy start: it creates the run of the occurrence as a
// trigger does, with every limit out of the way.
func (w *schedWorld) start(ctx context.Context, in scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
	w.mu.Lock()
	w.starts = append(w.starts, in)
	w.mu.Unlock()
	tenantID, err := shared.IDFromString(in.TenantID)
	if err != nil {
		return nil, err
	}
	scanID, err := shared.IDFromString(in.ScanID)
	if err != nil {
		return nil, err
	}
	tpl, _ := shared.IDFromString(scanapp.QuickScanTemplateID)
	run, err := scanrun.NewRun(tpl, tenantID, nil, scanworkflow.TriggerTypeSchedule, "", map[string]any{})
	if err != nil {
		return nil, err
	}
	run.ScanID, run.ScheduledFor = &scanID, in.ScheduledFor
	return run, w.runs.CreateRunIfUnderLimit(ctx, run, 1_000_000, 1_000_000)
}

type schedState struct {
	next     *time.Time
	missed   *time.Time
	reason   string
	attempts int
	runs     int // runs of the occurrence asked about
	allRuns  int
	status   string // status of the occurrence's run
	refusal  string
}

func (w *schedWorld) state(scanID shared.ID, occurrence time.Time) schedState {
	w.t.Helper()
	var s schedState
	if err := w.db.QueryRowContext(context.Background(), `
		SELECT next_run_at, last_missed_at, COALESCE(last_missed_reason, ''), schedule_claim_attempts,
		       (SELECT count(*) FROM scan_runs r WHERE r.scan_id = s.id AND r.scheduled_for = $2),
		       (SELECT count(*) FROM scan_runs r WHERE r.scan_id = s.id),
		       COALESCE((SELECT r.status FROM scan_runs r WHERE r.scan_id = s.id AND r.scheduled_for = $2), ''),
		       COALESCE((SELECT r.refusal_code FROM scan_runs r WHERE r.scan_id = s.id AND r.scheduled_for = $2), '')
		FROM scans s WHERE id = $1`, scanID.String(), occurrence).
		Scan(&s.next, &s.missed, &s.reason, &s.attempts, &s.runs, &s.allRuns, &s.status, &s.refusal); err != nil {
		w.t.Fatal(err)
	}
	return s
}

func (w *schedWorld) startsOf(scanID shared.ID) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, in := range w.starts {
		if in.ScanID == scanID.String() {
			n++
		}
	}
	return n
}

// crashStore is a store whose replica dies right before one write.
type crashStore struct {
	scan.ScheduleStore
	at string
}

func (c crashStore) die(at string) {
	if c.at == at {
		panic("replica died before " + at)
	}
}

func (c crashStore) AdvanceServed(ctx context.Context, cl scan.ScheduleClaim, next *time.Time) (bool, error) {
	c.die("advance")
	return c.ScheduleStore.AdvanceServed(ctx, cl, next)
}

func (c crashStore) SkipOccurrence(ctx context.Context, cl scan.ScheduleClaim, next *time.Time) (bool, error) {
	c.die("skip")
	return c.ScheduleStore.SkipOccurrence(ctx, cl, next)
}

func (c crashStore) MissOccurrence(ctx context.Context, cl scan.ScheduleClaim, next *time.Time, reason string) (bool, error) {
	c.die("miss")
	return c.ScheduleStore.MissOccurrence(ctx, cl, next, reason)
}

func (c crashStore) RetryOccurrence(ctx context.Context, cl scan.ScheduleClaim, d time.Duration) (bool, error) {
	c.die("retry")
	return c.ScheduleStore.RetryOccurrence(ctx, cl, d)
}

func TestScanScheduler_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "scansched", "../../../migrations")
	pg := &postgres.DB{DB: db}

	run := func(name string, f func(t *testing.T, w *schedWorld)) {
		t.Run(name, func(t *testing.T) {
			w := &schedWorld{t: t, db: db, scans: postgres.NewScanRepository(pg), runs: postgres.NewScanRunRepository(pg)}
			w.exec(`DELETE FROM scan_runs`)
			w.exec(`DELETE FROM scans`)
			w.exec(`DELETE FROM controller_leases`)
			f(t, w)
		})
	}
	justDue := func() time.Time { return time.Now().Add(-time.Minute).UTC().Truncate(time.Second) }
	threeHoursAgo := func() time.Time { return time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour) }

	run("two schedulers start each occurrence once, in the scan's own organization", func(t *testing.T, w *schedWorld) {
		due := justDue()
		owner := map[string]string{}
		for range 3 {
			tenantID := w.tenant()
			for range 30 {
				owner[w.hourly(tenantID, due).String()] = tenantID.String()
			}
		}
		a, b := w.scheduler(6, w.start), w.scheduler(6, w.start)
		var wg sync.WaitGroup
		for _, s := range []*scanapp.ScanScheduler{a, b} {
			wg.Add(1)
			go func() { defer wg.Done(); s.PollForTest() }()
		}
		wg.Wait()
		// Whatever one of them left locked for the other is picked up.
		a.PollForTest()

		if len(w.starts) != len(owner) {
			t.Fatalf("%d starts for %d occurrences", len(w.starts), len(owner))
		}
		for _, in := range w.starts {
			if owner[in.ScanID] != in.TenantID {
				t.Fatalf("scan %s of %s was started for %s", in.ScanID, owner[in.ScanID], in.TenantID)
			}
			id, _ := shared.IDFromString(in.ScanID)
			if s := w.state(id, due); s.runs != 1 || s.allRuns != 1 || s.next == nil || !s.next.After(time.Now()) {
				t.Fatalf("scan %s: %+v, want one run and the next occurrence ahead", in.ScanID, s)
			}
		}
	})

	run("a replica that dies loses nothing and doubles nothing", func(t *testing.T, w *schedWorld) {
		refused := shared.NewDomainError("NO_SENSOR_AVAILABLE", "No sensor is online.", shared.ErrValidation)
		opening := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
		overlap := func(context.Context, scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
			return nil, scanapp.ErrScanRunInProgress
		}
		deferred := func(context.Context, scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
			return nil, &scanapp.WindowDeferError{Until: opening}
		}
		internal := func(context.Context, scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
			return nil, errors.New("connection reset")
		}
		refuse := func(sch **scanapp.ScanScheduler, dieBefore, dieAfter bool) scanapp.StartForTest {
			return func(ctx context.Context, in scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
				if dieBefore {
					panic("replica died before the blocked run")
				}
				tid, _ := shared.IDFromString(in.TenantID)
				id, _ := shared.IDFromString(in.ScanID)
				sc, err := w.scans.GetByTenantAndID(ctx, tid, id)
				if err != nil {
					return nil, err
				}
				(*sch).RefuseForTest(ctx, in, sc, refused)
				if dieAfter {
					panic("replica died after the blocked run")
				}
				return nil, refused
			}
		}
		type outcome struct {
			runs   int
			status string
			next   *time.Time // nil: any time ahead
			missed bool
		}
		started := outcome{runs: 1, status: "pending"}
		blocked := outcome{runs: 1, status: "blocked"}
		var dying, healthy *scanapp.ScanScheduler
		for _, tc := range []struct {
			name    string
			storeAt string // the write before which the replica dies
			missed  bool   // the occurrence passed while nothing was running
			first   scanapp.StartForTest
			second  scanapp.StartForTest
			want    outcome
		}{
			{name: "before the run exists", want: started, second: w.start,
				first: func(context.Context, scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
					panic("replica died before the run")
				}},
			{name: "after the run was created", want: started, second: w.start,
				first: func(ctx context.Context, in scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
					if _, err := w.start(ctx, in); err != nil {
						return nil, err
					}
					panic("replica died after the run")
				}},
			{name: "before the schedule moves on", storeAt: "advance", first: w.start, second: w.start, want: started},
			{name: "before a blocked run", first: refuse(&dying, true, false), second: refuse(&healthy, false, false), want: blocked},
			{name: "after a blocked run", first: refuse(&dying, false, true), second: refuse(&healthy, false, false), want: blocked},
			{name: "before an overlap is skipped", storeAt: "skip", first: overlap, second: overlap, want: outcome{}},
			{name: "before a deferral", storeAt: "skip", first: deferred, second: deferred, want: outcome{next: &opening}},
			{name: "before a miss is recorded", storeAt: "miss", missed: true, first: w.start, second: w.start, want: outcome{missed: true}},
			{name: "before a failed start is postponed", storeAt: "retry", first: internal, second: w.start, want: started},
		} {
			t.Run(tc.name, func(t *testing.T) {
				due := justDue()
				if tc.missed {
					due = threeHoursAgo()
					w.exec(`DELETE FROM controller_leases`)
				}
				id := w.hourly(w.tenant(), due)
				dying = scanapp.NewSchedulerForTest(crashStore{w.scans, tc.storeAt}, w.scans, w.runs, 2, time.Second, tc.first)
				healthy = w.scheduler(2, tc.second)

				dying.PollForTest()
				if s := w.state(id, due); s.next == nil || !s.next.Equal(due) || s.missed != nil {
					t.Fatalf("after the crash: %+v, want the occurrence still due", s)
				}
				before := w.startsOf(id)
				healthy.PollForTest()
				if w.startsOf(id) != before {
					t.Fatal("taken over while the dead replica's claim still held")
				}
				w.expire()
				healthy.PollForTest()
				healthy.PollForTest()

				s := w.state(id, due)
				if s.runs != tc.want.runs || s.allRuns != tc.want.runs || s.status != tc.want.status || (s.missed != nil) != tc.want.missed {
					t.Fatalf("after the recovery: %+v, want %+v", s, tc.want)
				}
				if s.next == nil || !s.next.After(time.Now()) || (tc.want.next != nil && !s.next.Equal(*tc.want.next)) {
					t.Fatalf("next run = %v, want it moved on", s.next)
				}
				if tc.want.missed && !s.missed.Equal(due) {
					t.Fatalf("missed = %v, want %v", s.missed, due)
				}
			})
		}
	})

	run("a backlog drains on a bounded number of workers", func(t *testing.T, w *schedWorld) {
		const workers, total = 4, 60
		w.watched(24 * time.Hour) // the scheduler was running all along
		due, tenantID := threeHoursAgo(), w.tenant()
		ids := make([]shared.ID, 0, total)
		for range total {
			ids = append(ids, w.hourly(tenantID, due))
		}
		var now, most atomic.Int32
		s := w.scheduler(workers, func(ctx context.Context, in scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
			n := now.Add(1)
			defer now.Add(-1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			time.Sleep(5 * time.Millisecond)
			return w.start(ctx, in)
		})
		s.PollForTest()
		if m := most.Load(); m > workers || m < 2 {
			t.Fatalf("%d starts at once, want up to %d", m, workers)
		}
		for _, id := range ids {
			if st := w.state(id, due); st.runs != 1 || st.missed != nil || !st.next.After(time.Now()) {
				t.Fatalf("scan in the backlog: %+v, want its run and no miss", st)
			}
		}
	})

	run("slow starts never pile up across ticks", func(t *testing.T, w *schedWorld) {
		tenantID := w.tenant()
		for range 10 {
			w.hourly(tenantID, justDue())
		}
		release, begun := make(chan struct{}), make(chan struct{}, 10)
		s := scanapp.NewSchedulerForTest(w.scans, w.scans, w.runs, 2, 5*time.Second,
			func(ctx context.Context, in scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
				begun <- struct{}{}
				<-release
				return w.start(ctx, in)
			})
		done := make(chan struct{})
		go func() { defer close(done); s.PollForTest() }()
		<-begun
		<-begun
		time.Sleep(200 * time.Millisecond)
		var claimed int
		if err := w.db.QueryRowContext(context.Background(), `SELECT count(*) FROM scans WHERE schedule_claim_until > NOW()`).Scan(&claimed); err != nil {
			t.Fatal(err)
		}
		if len(begun) != 0 || claimed != 2 {
			t.Fatalf("%d more starts and %d claims with both workers busy, want 0 and 2", len(begun), claimed)
		}
		close(release)
		<-done
		if len(w.starts) != 10 {
			t.Fatalf("starts = %d, want all 10", len(w.starts))
		}
	})

	run("an occurrence that really was missed is recorded, not run", func(t *testing.T, w *schedWorld) {
		due := threeHoursAgo()
		down := w.hourly(w.tenant(), due)
		w.scheduler(2, w.start).PollForTest() // the first scheduler since the outage
		if s := w.state(down, due); s.runs != 0 || s.missed == nil || s.reason != scan.MissReasonPlatformUnavailable || !s.next.After(time.Now()) {
			t.Fatalf("missed in an outage: %+v", s)
		}

		// The scheduler ran, but the organization was suspended meanwhile.
		w.watched(24 * time.Hour)
		back := w.tenant()
		orgs := postgres.NewOrganizationStatusRepository(pg)
		if ok, err := orgs.Suspend(context.Background(), back, nil, "test", time.Now()); err != nil || !ok {
			t.Fatalf("suspend: %v %v", ok, err)
		}
		id := w.hourly(back, due)
		s := w.scheduler(2, w.start)
		s.PollForTest()
		if st := w.state(id, due); st.attempts != 0 || !st.next.Equal(due) {
			t.Fatalf("a suspended organization's scan was claimed: %+v", st)
		}
		if ok, err := orgs.Unsuspend(context.Background(), back); err != nil || !ok {
			t.Fatalf("unsuspend: %v %v", ok, err)
		}
		s.PollForTest()
		if st := w.state(id, due); st.runs != 0 || st.missed == nil {
			t.Fatalf("missed while suspended: %+v", st)
		}
		if len(w.starts) != 0 {
			t.Fatalf("starts = %d, want none", len(w.starts))
		}
	})

	run("a start whose scope check could not be made runs a little later", func(t *testing.T, w *schedWorld) {
		tenantID, now := w.tenant(), time.Now().UTC()
		later, soon := now.Add(12*time.Hour), now.Add(2*time.Minute).Truncate(time.Minute)
		for name, tc := range map[string]struct {
			due  time.Time
			cron string
			want func(next, polled time.Time) bool
		}{
			"the schedule comes later": {justDue(), fmt.Sprintf("0 %d * * *", later.Hour()), func(next, polled time.Time) bool {
				d := next.Sub(polled.Add(scanrun.ScopeCheckRetry))
				return d > -10*time.Second && d < 10*time.Second
			}},
			// Occurrences are at least MinScheduleInterval apart, so only a
			// late start has its next one this close.
			"the schedule comes first": {justDue().Add(-30 * time.Minute), fmt.Sprintf("%d * * * *", soon.Minute()), func(next, _ time.Time) bool { return next.Equal(soon) }},
		} {
			t.Run(name, func(t *testing.T) {
				due := tc.due
				id := w.hourly(tenantID, due)
				w.exec(`UPDATE scans SET schedule_cron = $2 WHERE id = $1`, id.String(), tc.cron)
				var s *scanapp.ScanScheduler
				unread := true
				s = w.scheduler(2, func(ctx context.Context, in scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
					if !unread {
						return w.start(ctx, in)
					}
					sc, err := w.scans.GetByTenantAndID(ctx, tenantID, id)
					if err != nil {
						return nil, err
					}
					cause := fmt.Errorf("targets not checked: %w", scope.ErrDerivedUnavailable)
					s.RefuseForTest(ctx, in, sc, cause)
					return nil, cause
				})
				s.PollForTest()
				st := w.state(id, due)
				if st.runs != 1 || st.status != "blocked" || st.refusal != scanrun.RefusalScopeCheckUnavailable || st.next == nil || !tc.want(*st.next, time.Now()) {
					t.Fatalf("%+v next %v, want a blocked run that says why and the next try", st, st.next)
				}
				// That try is an occurrence of its own, and starts.
				unread = false
				again := justDue().Add(time.Second)
				w.exec(`UPDATE scans SET next_run_at = $2 WHERE id = $1`, id.String(), again)
				s.PollForTest()
				if st := w.state(id, again); st.runs != 1 || st.status != "pending" || st.allRuns != 2 {
					t.Fatalf("the later try: %+v, want its run", st)
				}
			})
		}
	})

	run("a scan that always fails is retried slowly, then blocked, and stops nobody", func(t *testing.T, w *schedWorld) {
		for _, tc := range []struct {
			name string
			fail func()
		}{
			{"an error", func() {}},
			{"a crash", func() { panic("this scan takes the replica down") }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				due, tenantID := justDue(), w.tenant()
				bad := w.hourly(tenantID, due.Add(-time.Second)) // first in line
				good := w.hourly(tenantID, due)
				tried := 0
				s := w.scheduler(1, func(ctx context.Context, in scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
					if in.ScanID == bad.String() {
						tried++
						tc.fail()
						return nil, errors.New("internal failure")
					}
					return w.start(ctx, in)
				})
				s.PollForTest()
				if st := w.state(good, due); st.runs != 1 {
					t.Fatalf("the healthy scan did not start: %+v", st)
				}
				s.PollForTest()
				s.PollForTest()
				if tried != 1 {
					t.Fatalf("tried %d times without waiting", tried)
				}
				for range 8 {
					w.expire()
					s.PollForTest()
				}
				if tried != 5 {
					t.Fatalf("tried %d times, want 5", tried)
				}
				st := w.state(bad, due.Add(-time.Second))
				if st.runs != 1 || st.status != "blocked" || st.refusal != scanapp.CodeScheduledStartFailed || !st.next.After(time.Now()) {
					t.Fatalf("after the last attempt: %+v, want a blocked run and the next occurrence", st)
				}
			})
		}
	})

	run("a failed start is tried again after 1, 2, 4 and 8 minutes", func(t *testing.T, w *schedWorld) {
		due := justDue()
		id := w.hourly(w.tenant(), due)
		s := w.scheduler(1, func(context.Context, scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
			return nil, errors.New("internal failure")
		})
		for attempt, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute} {
			w.expire()
			s.PollForTest()
			var left float64
			if err := w.db.QueryRowContext(context.Background(),
				`SELECT EXTRACT(EPOCH FROM schedule_claim_until - NOW()) FROM scans WHERE id = $1`, id.String()).Scan(&left); err != nil {
				t.Fatal(err)
			}
			if got := time.Duration(left * float64(time.Second)); got > want || got < want-30*time.Second {
				t.Fatalf("after failed attempt %d the next try is in %v, want %v", attempt+1, got, want)
			}
		}
	})

	run("an organization with many due scans does not starve the others", func(t *testing.T, w *schedWorld) {
		due := justDue()
		small1, big, small2 := w.tenant(), w.tenant(), w.tenant()
		for range 40 {
			w.hourly(big, due.Add(-30*time.Second)) // older than everyone else's
		}
		w.hourly(small1, due)
		w.hourly(small2, due)
		w.scheduler(1, w.start).PollForTest()
		if len(w.starts) != 42 {
			t.Fatalf("starts = %d, want 42", len(w.starts))
		}
		seen := map[string]bool{}
		for _, in := range w.starts[:3] {
			seen[in.TenantID] = true
		}
		if len(seen) != 3 {
			t.Fatalf("the first three starts served %d organizations, want 3", len(seen))
		}
	})

	run("an edit made during the start wins", func(t *testing.T, w *schedWorld) {
		due := justDue()
		id := w.hourly(w.tenant(), due)
		edited := time.Now().Add(5 * time.Hour).UTC().Truncate(time.Second)
		w.scheduler(1, func(ctx context.Context, in scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
			w.exec(`UPDATE scans SET next_run_at = $2 WHERE id = $1`, id.String(), edited)
			return w.start(ctx, in)
		}).PollForTest()
		if s := w.state(id, due); s.runs != 1 || !s.next.Equal(edited) {
			t.Fatalf("%+v, want one run and the edited time %v", s, edited)
		}
	})

	run("a scan whose settings cannot be read is parked", func(t *testing.T, w *schedWorld) {
		due := justDue()
		bad, good := w.hourly(w.tenant(), due), w.hourly(w.tenant(), due)
		w.exec(`UPDATE scans SET step_params = '{"*:vuln.templates": [1, 2]}' WHERE id = $1`, bad.String())
		w.scheduler(1, w.start).PollForTest()
		if s := w.state(bad, due); s.next != nil || s.reason != scan.MissReasonSettingsUnreadable || s.runs != 0 {
			t.Fatalf("unreadable scan: %+v", s)
		}
		if s := w.state(good, due); s.runs != 1 {
			t.Fatalf("healthy scan: %+v", s)
		}
	})

	run("stop gives back what was not started", func(t *testing.T, w *schedWorld) {
		due := justDue()
		id := w.hourly(w.tenant(), due)
		begun := make(chan struct{})
		s := scanapp.NewSchedulerForTest(w.scans, w.scans, w.runs, 1, 50*time.Millisecond,
			func(ctx context.Context, _ scanapp.TriggerScanExecInput) (*scanrun.Run, error) {
				close(begun)
				<-ctx.Done()
				return nil, fmt.Errorf("start: %w", ctx.Err())
			})
		s.Start()
		<-begun
		s.Stop()
		s.Stop() // harmless
		if st := w.state(id, due); st.attempts != 0 || st.runs != 0 || !st.next.Equal(due) {
			t.Fatalf("after stop: %+v, want the occurrence due and not counted as tried", st)
		}
		// Another replica takes it at once, without waiting for the lease.
		w.scheduler(1, w.start).PollForTest()
		if st := w.state(id, due); st.runs != 1 {
			t.Fatalf("not taken over: %+v", st)
		}
	})
}
