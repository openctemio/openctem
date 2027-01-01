package postgres

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// betweenJobs is one organization with a sensor that has a free place and a
// job it took some time ago.
type betweenJobs struct {
	db             *sql.DB
	repo           *CommandRepository
	runs           *ScanRunRepository
	tenant, sensor shared.ID
}

func newBetweenJobs(ctx context.Context, t *testing.T, db *sql.DB, tool string) *betweenJobs {
	t.Helper()
	f := &betweenJobs{db: db, repo: NewCommandRepository(&DB{DB: db}), runs: NewScanRunRepository(&DB{DB: db}),
		tenant: seedTestTenant(ctx, t, db)}
	f.sensor = seedZoneSensor(ctx, t, db, &f.tenant, "s", zoneSensorOpts{tools: []string{tool}})
	return f
}

// job gives the sensor a finished job of tool, taken and finished that long ago.
func (f *betweenJobs) job(ctx context.Context, t *testing.T, tool string, ago time.Duration) {
	t.Helper()
	run := seedDeadlineRun(ctx, t, f.db, f.tenant, time.Minute, 2*time.Hour, scanrun.DeadlineReasonWorkflowMaxDuration)
	id := createRunCommand(ctx, t, f.repo, f.tenant, run, tool, 1)
	if ok, err := f.repo.ClaimForSensor(ctx, f.tenant, id, f.sensor.String()); err != nil || !ok {
		t.Fatalf("job not claimed: %v %v", ok, err)
	}
	if _, err := f.db.ExecContext(ctx, `UPDATE commands SET status = 'completed',
		acknowledged_at = NOW() - make_interval(secs => $2), completed_at = NOW() - make_interval(secs => $2)
		WHERE id = $1`, id.String(), ago.Seconds()); err != nil {
		t.Fatal(err)
	}
}

// waiting queues two nuclei runs nobody has taken: one still within its
// deadline (the unclaimed-run reaper's case) and one past it (the run
// timeout's case).
func (f *betweenJobs) waiting(ctx context.Context, t *testing.T, ago time.Duration) (unclaimed, overdue string) {
	t.Helper()
	unclaimed = seedDeadlineRun(ctx, t, f.db, f.tenant, ago, 2*time.Hour, scanrun.DeadlineReasonWorkflowMaxDuration)
	createRunCommand(ctx, t, f.repo, f.tenant, unclaimed, "nuclei", 5)
	overdue = seedDeadlineRun(ctx, t, f.db, f.tenant, ago, -time.Minute, scanrun.DeadlineReasonWorkflowMaxDuration)
	createRunCommand(ctx, t, f.repo, f.tenant, overdue, "nuclei", 5)
	return unclaimed, overdue
}

// settle runs the two reapers and returns the run's status and its step's
// error code. The unclaimed-run reaper goes first, so a run still within its
// deadline is judged by it.
func (f *betweenJobs) settle(ctx context.Context, t *testing.T, runID string) (status, code string) {
	t.Helper()
	if _, err := f.runs.AbortUnclaimedRunsReporting(ctx, time.Minute, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := f.runs.MarkTimedOutRunsReporting(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueryRowContext(ctx, `SELECT pr.status, COALESCE((SELECT sr.error_code FROM scan_run_steps sr
		WHERE sr.scan_run_id = pr.id LIMIT 1), '') FROM scan_runs pr WHERE pr.id = $1`, runID).Scan(&status, &code); err != nil {
		t.Fatal(err)
	}
	return status, code
}

func (f *betweenJobs) expectWaiting(ctx context.Context, t *testing.T, runIDs ...string) {
	t.Helper()
	for _, id := range runIDs {
		if status, code := f.settle(ctx, t, id); status != "running" {
			t.Errorf("a run waiting behind a working sensor ended %q %q", status, code)
		}
	}
}

func (f *betweenJobs) expectEnded(ctx context.Context, t *testing.T, unclaimed, overdue string) {
	t.Helper()
	if status, code := f.settle(ctx, t, unclaimed); status != "failed" || code != "NO_SENSOR" {
		t.Errorf("unclaimed run: status %q code %q, want failed NO_SENSOR", status, code)
	}
	if status, _ := f.settle(ctx, t, overdue); status == "running" {
		t.Error("a run past its deadline with nothing working on it was kept open")
	}
}

// A sensor between two jobs has a free place for a moment. That is not "no
// sensor picked up this run's work": it took or finished a job recently.
func TestQueueWait_SensorBetweenJobs_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	exec := func(t *testing.T, query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("a job finished five minutes ago", func(t *testing.T) {
		f := newBetweenJobs(ctx, t, db, "nuclei")
		f.job(ctx, t, "nuclei", 5*time.Minute)
		unclaimed, overdue := f.waiting(ctx, t, 3*time.Hour)
		f.expectWaiting(ctx, t, unclaimed, overdue)
	})
	t.Run("idle for longer than the window", func(t *testing.T) {
		f := newBetweenJobs(ctx, t, db, "nuclei")
		f.job(ctx, t, "nuclei", 16*time.Minute)
		unclaimed, overdue := f.waiting(ctx, t, 3*time.Hour)
		f.expectEnded(ctx, t, unclaimed, overdue)
	})
	t.Run("offline since its last job", func(t *testing.T) {
		f := newBetweenJobs(ctx, t, db, "nuclei")
		f.job(ctx, t, "nuclei", 5*time.Minute)
		exec(t, `UPDATE sensors SET health = 'offline' WHERE id = $1`, f.sensor.String())
		unclaimed, overdue := f.waiting(ctx, t, 3*time.Hour)
		f.expectEnded(ctx, t, unclaimed, overdue)
	})
	t.Run("a busy sensor without the tool", func(t *testing.T) {
		f := newBetweenJobs(ctx, t, db, "httpx")
		f.job(ctx, t, "httpx", 5*time.Minute)
		exec(t, `UPDATE sensors SET max_concurrent_jobs = 1 WHERE id = $1`, f.sensor.String())
		unclaimed, overdue := f.waiting(ctx, t, 3*time.Hour)
		f.expectEnded(ctx, t, unclaimed, overdue)
	})
	t.Run("a sensor of another zone", func(t *testing.T) {
		f := newBetweenJobs(ctx, t, db, "nuclei")
		f.job(ctx, t, "nuclei", 5*time.Minute)
		zone := func(name, ranges string) string {
			var id string
			if err := db.QueryRowContext(ctx, `INSERT INTO scan_zones (tenant_id, name, ranges) VALUES ($1, $2, $3) RETURNING id`,
				f.tenant.String(), name, ranges).Scan(&id); err != nil {
				t.Fatal(err)
			}
			return id
		}
		mine, other := zone("a", "{10.77.0.0/16}"), zone("b", "{10.78.0.0/16}")
		exec(t, `INSERT INTO scan_zone_sensors (tenant_id, zone_id, sensor_id) VALUES ($1, $2, $3)`,
			f.tenant.String(), mine, f.sensor.String())
		unclaimed, overdue := f.waiting(ctx, t, 3*time.Hour)
		exec(t, `UPDATE commands SET scan_zone_id = $1 WHERE tenant_id = $2 AND status = 'pending'`, other, f.tenant.String())
		f.expectEnded(ctx, t, unclaimed, overdue)
	})
	t.Run("only another organization has a working sensor", func(t *testing.T) {
		theirs := newBetweenJobs(ctx, t, db, "nuclei")
		theirs.job(ctx, t, "nuclei", 5*time.Minute)
		f := newBetweenJobs(ctx, t, db, "nuclei")
		unclaimed, overdue := f.waiting(ctx, t, 3*time.Hour)
		f.expectEnded(ctx, t, unclaimed, overdue)
	})
	t.Run("a command closed without being taken", func(t *testing.T) {
		f := newBetweenJobs(ctx, t, db, "nuclei")
		f.job(ctx, t, "nuclei", 5*time.Minute)
		exec(t, `UPDATE commands SET status = 'failed', acknowledged_at = NULL WHERE tenant_id = $1`, f.tenant.String())
		unclaimed, overdue := f.waiting(ctx, t, 3*time.Hour)
		f.expectEnded(ctx, t, unclaimed, overdue)
	})
	t.Run("work pinned to another sensor", func(t *testing.T) {
		f := newBetweenJobs(ctx, t, db, "nuclei")
		f.job(ctx, t, "nuclei", 5*time.Minute)
		gone := seedZoneSensor(ctx, t, db, &f.tenant, "gone", zoneSensorOpts{tools: []string{"nuclei"}, health: "offline"})
		unclaimed, overdue := f.waiting(ctx, t, 3*time.Hour)
		exec(t, `UPDATE commands SET sensor_id = $1 WHERE tenant_id = $2 AND status = 'pending'`, gone.String(), f.tenant.String())
		f.expectEnded(ctx, t, unclaimed, overdue)
	})
	t.Run("the platform cap ends the wait", func(t *testing.T) {
		f := newBetweenJobs(ctx, t, db, "nuclei")
		f.job(ctx, t, "nuclei", 5*time.Minute)
		_, overdue := f.waiting(ctx, t, (AbsoluteRunTimeoutSeconds+60)*time.Second)
		if status, _ := f.settle(ctx, t, overdue); status == "running" {
			t.Error("a run past the platform cap was kept open")
		}
	})
}

// The lookup of a sensor's recent jobs runs for every waiting task on every
// reaper tick: it reads the activity index, not the sensor's history.
func TestQueueWait_RecentJobUsesTheActivityIndex_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	f := newBetweenJobs(ctx, t, db, "nuclei")
	f.waiting(ctx, t, time.Hour)
	execInParts(ctx, t, db, 20000, `INSERT INTO commands (id, tenant_id, type, status, payload, sensor_id, acknowledged_at, completed_at)
		SELECT gen_random_uuid(), $1::uuid, 'scan', 'completed', '{}', $2::uuid, NOW() - INTERVAL '2 days', NOW() - INTERVAL '2 days'
		FROM generate_series($3::int, $4::int)`, f.tenant.String(), f.sensor.String())
	// Only the owner of the tables gets statistics; for another role it is a warning.
	if _, err := testdb.OpenMigrator(t).ExecContext(ctx, `ANALYZE commands; ANALYZE sensors`); err != nil {
		t.Fatal(err)
	}
	rows, err := db.QueryContext(ctx, `EXPLAIN SELECT count(*) FROM commands WHERE commands.tenant_id = $1::uuid
		AND commands.status = 'pending' AND `+queueWaitSQL(false), f.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "idx_commands_sensor_activity") {
		t.Errorf("recent jobs are not looked up by the activity index:\n%s", plan.String())
	}
}
