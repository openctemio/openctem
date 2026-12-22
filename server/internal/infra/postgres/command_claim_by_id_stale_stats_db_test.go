package postgres

import (
	"context"
	"database/sql"
	"reflect"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A claim by id right after a burst of new jobs, before the database has
// counted them: the planner still believes the organization has next to no
// pending rows. The claim must touch only the ids it was given; walking
// every pending row and locking once per row made one claim behind 12,000
// fresh jobs take 81 s. staleBurst rows and claimByIDDeadline are sized so
// that the old plan misses the deadline many times over and the bounded one
// meets it with a wide margin.
const (
	staleBurst        = 6000
	claimByIDDeadline = 3 * time.Second
)

// insertPendingBurst adds n pending nuclei scans of tenant in one statement,
// created before anything the test adds later, and no ANALYZE after it.
func insertPendingBurst(ctx context.Context, t *testing.T, db *sql.DB, tenant shared.ID, platform bool, tool string, n int) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `
		INSERT INTO commands (tenant_id, type, priority, payload, status, is_platform_job, queued_at, created_at)
		SELECT $1, 'scan', 'normal', jsonb_build_object('scanner', $2::text, 'targets', jsonb_build_array('burst-' || g)),
		       'pending', $3, NOW() - INTERVAL '1 hour', NOW() - INTERVAL '2 hours' + make_interval(secs => g * 0.001)
		FROM generate_series(1, $4::int) g`, tenant.String(), tool, platform, n); err != nil {
		t.Fatalf("insert burst: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(),
			`DELETE FROM commands WHERE tenant_id = $1 AND payload->'targets'->>0 LIKE 'burst-%'`, tenant.String())
	})
}

func TestClaimManyForSensor_BoundedWhenRowCountsAreStale(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	cmds := NewCommandRepository(&DB{DB: sqlDB})
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)
	s := seedZoneSensor(ctx, t, sqlDB, &tenant, "stale-claimer", zoneSensorOpts{tools: []string{"nuclei"}})
	peer := seedZoneSensor(ctx, t, sqlDB, &tenant, "stale-peer", zoneSensorOpts{tools: []string{"nuclei"}})

	insertPendingBurst(ctx, t, sqlDB, tenant, false, "nuclei", staleBurst)
	target := createZoneCommand(ctx, t, cmds, tenant, nil, nil, "nuclei")
	foreign := createZoneCommand(ctx, t, cmds, other, nil, nil, "nuclei")

	cctx, cancel := context.WithTimeout(ctx, claimByIDDeadline)
	defer cancel()
	start := time.Now()
	got, err := cmds.ClaimManyForSensor(cctx, tenant, s, nil, []shared.ID{target, foreign})
	took := time.Since(start)
	if err != nil {
		t.Fatalf("claim by id behind %d fresh jobs: %v after %s (deadline %s)", staleBurst, err, took, claimByIDDeadline)
	}
	if !reflect.DeepEqual(got, []shared.ID{target}) {
		t.Fatalf("claimed %v, want only %v (the other organization's id must not be claimed)", got, target)
	}
	t.Logf("claim by id behind %d fresh jobs took %s", staleBurst, took)

	// Taken once: another sensor of the organization asking for the same id
	// gets nothing, and the holder stays.
	if again, err := cmds.ClaimManyForSensor(ctx, tenant, peer, nil, []shared.ID{target}); err != nil || len(again) != 0 {
		t.Fatalf("second claim of a held command: %v %v", again, err)
	}
	c, err := cmds.GetByTenantAndID(ctx, tenant, target)
	if err != nil || c.Status != command.CommandStatusAcknowledged || c.SensorID == nil || *c.SensorID != s || c.LeaseEpoch != 1 {
		t.Fatalf("claimed command: %+v %v", c, err)
	}
	// The other organization's command is untouched.
	f, err := cmds.GetByTenantAndID(ctx, other, foreign)
	if err != nil || f.Status != command.CommandStatusPending || f.SensorID != nil {
		t.Fatalf("other organization's command: %+v %v", f, err)
	}
}

func TestClaimManyShared_BoundedWhenRowCountsAreStale(t *testing.T) {
	db := openPlatformJobDB(t)
	ctx := context.Background()
	repo := NewCommandRepository(&DB{DB: db})
	tool := uniqueTool()
	a := seedSharedSensor(ctx, t, db, sharedSensorSeed{tools: []string{tool}})
	b := seedSharedSensor(ctx, t, db, sharedSensorSeed{tools: []string{tool}})
	tenant := seedTestTenant(ctx, t, db)

	insertPendingBurst(ctx, t, db, tenant, true, tool, staleBurst)
	job := seedSharedJob(ctx, t, db, tenant, sharedJobSeed{tool: tool, platform: true})
	own := seedSharedJob(ctx, t, db, tenant, sharedJobSeed{tool: tool}) // the organization's own job, not shared

	cctx, cancel := context.WithTimeout(ctx, claimByIDDeadline)
	defer cancel()
	start := time.Now()
	got, err := repo.ClaimManyShared(cctx, a, nil, []shared.ID{job, own}, nil)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("shared claim by id behind %d fresh jobs: %v after %s (deadline %s)", staleBurst, err, took, claimByIDDeadline)
	}
	if !reflect.DeepEqual(got, []shared.ID{job}) {
		t.Fatalf("claimed %v, want only %v (an organization's own job is never shared)", got, job)
	}
	t.Logf("shared claim by id behind %d fresh jobs took %s", staleBurst, took)

	if again, err := repo.ClaimManyShared(ctx, b, nil, []shared.ID{job}, nil); err != nil || len(again) != 0 {
		t.Fatalf("a held shared job was claimed again: %v %v", again, err)
	}
	if held, err := repo.GetHeldSharedJobForPlatform(ctx, a, job); err != nil || held.SensorID == nil || *held.SensorID != a {
		t.Fatalf("holder: %+v %v", held, err)
	}
}
