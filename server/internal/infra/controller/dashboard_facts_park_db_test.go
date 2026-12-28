package controller

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/dashboardfact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The dashboard change queue against the database (docs/architecture/
// dashboards.md, "A stuck queue"): a claim that cannot finish is rolled back
// and, before, was claimed again unchanged on every tick. Now the claim
// shrinks, the asset that alone exceeds the bound is parked, the rest of the
// queue drains, and the parked asset is processed by the reconcile retry once
// it can be. Parking and retries never touch another tenant.
func TestDashboardFactsQueue_StuckAssetIsParked_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping dashboard queue park test")
	}
	ctx := context.Background()
	open := func() *sql.DB {
		db, err := sql.Open("postgres", url)
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if err := db.PingContext(ctx); err != nil {
			t.Skipf("cannot reach DATABASE_URL: %v", err)
		}
		return db
	}
	db, holder := open(), open()
	repo := postgres.NewDashboardFactsRepository(&postgres.DB{DB: db})

	tenant, other := parkSeedTenant(ctx, t, db), parkSeedTenant(ctx, t, db)
	assets := make([]shared.ID, 5)
	for i := range assets {
		assets[i] = parkSeedAsset(ctx, t, db, tenant, 3)
	}
	otherAsset := parkSeedAsset(ctx, t, db, other, 3)
	stuck := assets[0]
	queue := func(tid shared.ID) int {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM dash_dirty_assets WHERE tenant_id = $1`, tid.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before, otherBefore := queue(tenant), queue(other)
	if before == 0 || otherBefore == 0 {
		t.Fatal("seeding marked nothing")
	}

	// A session holds the stuck asset's recompute lock (as a long full run
	// step would), so every claim that includes it cannot finish.
	conn, err := holder.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	lockKey := fmt.Sprintf("dash_facts:%s:%s", tenant, stuck)
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, lockKey); err != nil {
		t.Fatal(err)
	}

	t.Run("before: the same claim stops every time and nothing drains", func(t *testing.T) {
		for i := 0; i < 2; i++ {
			_, err := repo.ProcessDirty(ctx, tenant, dashboardfact.DirtyClaim{Limit: 500}, 3*time.Second)
			be, ok := dashboardfact.AsBound(err)
			if !ok || be.Reason != dashboardfact.BoundLockTimeout {
				t.Fatalf("claim %d: %v, want a lock_timeout bound error", i, err)
			}
		}
		if n := queue(tenant); n != before {
			t.Fatalf("queue %d rows, want %d (a stopped claim is rolled back)", n, before)
		}
	})

	t.Run("after: the asset is parked and the rest drains", func(t *testing.T) {
		c := NewDashboardFactsController(repo, logger.NewNop())
		c.claim = 8 // 8, 2, 1: a few 2 s lock waits before the park
		// Ticks until only the stuck asset's marks are left (each stop
		// waits out the 2 s lock bound, so it takes one or two ticks).
		for tick := 0; tick < 4; tick++ {
			if _, err := c.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			var parked int
			_ = db.QueryRowContext(ctx, `SELECT count(*) FROM dash_dirty_parked WHERE tenant_id = $1`, tenant.String()).Scan(&parked)
			if parked > 0 && queue(tenant) == factMarksOf(ctx, t, db, tenant, stuck) {
				break
			}
		}
		var left int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM dash_dirty_assets WHERE tenant_id = $1 AND asset_id <> $2`,
			tenant.String(), stuck.String()).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left != 0 {
			t.Fatalf("%d marks of other assets left behind the stuck one", left)
		}
		var parkedAsset string
		var attempts int
		if err := db.QueryRowContext(ctx, `SELECT asset_id, attempts FROM dash_dirty_parked WHERE tenant_id = $1`,
			tenant.String()).Scan(&parkedAsset, &attempts); err != nil {
			t.Fatalf("parked row: %v", err)
		}
		if parkedAsset != stuck.String() || attempts != 1 {
			t.Fatalf("parked %s (attempts %d), want %s once", parkedAsset, attempts, stuck)
		}
		st, err := repo.Status(ctx, tenant, dashboardfact.RebuildInterval)
		if err != nil || st.ParkedAssets != 1 {
			t.Fatalf("status parked %d (%v), want 1", st.ParkedAssets, err)
		}
	})

	t.Run("another tenant cannot process or unpark it", func(t *testing.T) {
		n, err := repo.ProcessParked(ctx, other, stuck, 3*time.Second)
		if err != nil || n != 0 {
			t.Fatalf("cross-tenant process: %d (%v)", n, err)
		}
		var still int
		_ = db.QueryRowContext(ctx, `SELECT count(*) FROM dash_dirty_parked WHERE tenant_id = $1`, tenant.String()).Scan(&still)
		if still != 1 {
			t.Fatal("a cross-tenant call unparked the asset")
		}
		if _, ok, err := repo.ParkDirty(ctx, other, stuck, dashboardfact.BoundLockTimeout); err != nil || !ok {
			t.Fatalf("park under the other tenant: %v", err)
		}
		var otherParked int
		_ = db.QueryRowContext(ctx, `SELECT count(*) FROM dash_dirty_parked WHERE tenant_id = $1 AND asset_id = $2`,
			other.String(), otherAsset.String()).Scan(&otherParked)
		if otherParked != 0 {
			t.Fatal("parking under one tenant parked another tenant's asset")
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM dash_dirty_parked WHERE tenant_id = $1`, other.String()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a retry that still stops parks it again with a longer delay", func(t *testing.T) {
		if _, err := db.ExecContext(ctx, `UPDATE dash_dirty_parked SET retry_after = now() WHERE tenant_id = $1`, tenant.String()); err != nil {
			t.Fatal(err)
		}
		rc := NewDashboardFactReconcileController(repo, logger.NewNop())
		rc.retryParked(ctx, time.Now().Add(3*time.Second))
		var attempts int
		var delay float64
		if err := db.QueryRowContext(ctx, `SELECT attempts, EXTRACT(EPOCH FROM retry_after - now()) FROM dash_dirty_parked WHERE tenant_id = $1`,
			tenant.String()).Scan(&attempts, &delay); err != nil {
			t.Fatal(err)
		}
		if attempts != 2 || delay < 90 {
			t.Fatalf("attempts %d, next retry in %.0fs; want 2 and about 2 minutes", attempts, delay)
		}
	})

	t.Run("once it can finish, the retry processes and unparks it", func(t *testing.T) {
		if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, lockKey); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE dash_dirty_parked SET retry_after = now() WHERE tenant_id = $1`, tenant.String()); err != nil {
			t.Fatal(err)
		}
		rc := NewDashboardFactReconcileController(repo, logger.NewNop())
		rc.retryParked(ctx, time.Now().Add(10*time.Second))
		if n := queue(tenant); n != 0 {
			t.Fatalf("%d marks left after the retry", n)
		}
		var parked, facts int
		_ = db.QueryRowContext(ctx, `SELECT count(*) FROM dash_dirty_parked WHERE tenant_id = $1`, tenant.String()).Scan(&parked)
		_ = db.QueryRowContext(ctx, `SELECT COALESCE(sum(finding_count), 0) FROM dash_asset_state WHERE tenant_id = $1 AND asset_id = $2`,
			tenant.String(), stuck.String()).Scan(&facts)
		if parked != 0 || facts != 3 {
			t.Fatalf("parked %d, facts %d; want 0 and the asset's 3 findings", parked, facts)
		}
	})
}

func parkSeedTenant(ctx context.Context, t *testing.T, db *sql.DB) shared.ID {
	t.Helper()
	id := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'park test', $2)`,
		id.String(), "park-"+id.String()); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String()) })
	return id
}

func parkSeedAsset(ctx context.Context, t *testing.T, db *sql.DB, tenant shared.ID, findings int) shared.ID {
	t.Helper()
	id := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`,
		id.String(), tenant.String(), "park-"+id.String()+".example.com"); err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		SELECT $1::uuid, $2::uuid, 'sast', 'tool', 'park test', 'high', 'park-' || $2::text || '-' || g, 'new'
		FROM generate_series(1, $3) g`, tenant.String(), id.String(), findings); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	return id
}

func factMarksOf(ctx context.Context, t *testing.T, db *sql.DB, tenant, asset shared.ID) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM dash_dirty_assets WHERE tenant_id = $1 AND asset_id = $2`,
		tenant.String(), asset.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
