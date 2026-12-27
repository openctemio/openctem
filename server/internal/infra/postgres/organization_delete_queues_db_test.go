package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/dashboardfact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// seedQueuedOrganization creates an organization with one address, ports open
// on it and names that resolve to it: all of them wait in the asset queues and
// are marked for the dashboard.
func seedQueuedOrganization(ctx context.Context, t *testing.T, db *sql.DB, n int) shared.ID {
	t.Helper()
	tid := seedTestTenant(ctx, t, db)
	if _, err := db.ExecContext(ctx, `
		WITH ip AS (
			INSERT INTO assets (tenant_id, name, asset_type, status, properties)
			VALUES ($1, '192.0.2.10', 'ip_address', 'active', '{}') RETURNING id),
		p AS (
			INSERT INTO assets (tenant_id, name, asset_type, sub_type, status, properties)
			SELECT $1, '192.0.2.10:' || (1000 + g), 'service', 'open_port', 'active',
			       jsonb_build_object('port', 1000 + g, 'transport', 'tcp', 'service', 'http')
			FROM generate_series(1, $2::int) g RETURNING id),
		n AS (
			INSERT INTO assets (tenant_id, name, asset_type, status, properties)
			SELECT $1, 'h' || g || '.example.com', 'subdomain', 'active', '{}'
			FROM generate_series(1, $2::int) g RETURNING id)
		INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type)
		SELECT $1, ip.id, p.id, 'exposes' FROM ip, p
		UNION ALL
		SELECT $1, n.id, ip.id, 'resolves_to' FROM ip, n`, tid.String(), n); err != nil {
		t.Fatalf("seed organization: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO dash_dirty_assets (tenant_id, asset_id, reasons)
		SELECT tenant_id, id, 1 FROM assets WHERE tenant_id = $1`, tid.String()); err != nil {
		t.Fatalf("mark for the dashboard: %v", err)
	}
	return tid
}

// An organization is deleted while the workers process its assets. Before the
// two sides took one lock first, a worker held queue rows and waited for an
// asset or the organization, and the delete held those and waited for the
// queue rows: Postgres aborted one of them (40P01). Now neither fails, nothing
// of the organization is left, and the other organization's queue is drained.
func TestOrganizationDelete_WhileTheQueuesAreProcessed_DB(t *testing.T) {
	// A batch claims any organization's rows: on the shared database also those
	// of a test elsewhere that is deleting its organization.
	db := testdb.PrivateDatabase(t, "queue_delete", "../../../migrations")
	ctx := context.Background()
	d := &DB{DB: db}
	tenants, facts := NewTenantRepository(d), NewDashboardFactsRepository(d)
	ports, domains := NewAssetPortRepository(d), NewAssetDomainMembershipRepository(d)
	const rounds, assets = 25, 20

	kept := seedQueuedOrganization(ctx, t, db, assets)
	var current atomic.Value
	current.Store(kept)
	stop := make(chan struct{})
	var (
		wg        sync.WaitGroup
		deadlocks atomic.Int32
		other     sync.Map
	)
	work := func(name string, fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := fn(); isDeadlockError(err) {
					deadlocks.Add(1)
				} else if err != nil {
					other.Store(name, err)
				}
			}
		}()
	}
	for range 2 {
		work("ports", func() error { _, err := ports.ProcessQueue(ctx, 5, 10*time.Second); return err })
		work("domains", func() error { _, err := domains.ProcessQueue(ctx, 5, 10*time.Second); return err })
		work("dashboard", func() error {
			_, err := facts.ProcessDirty(ctx, current.Load().(shared.ID), dashboardfact.DirtyClaim{Limit: 5}, 10*time.Second)
			return err
		})
	}
	for i := range rounds {
		tid := seedQueuedOrganization(ctx, t, db, assets)
		current.Store(tid)
		time.Sleep(time.Duration(i%5) * 4 * time.Millisecond) // meet the workers at different moments
		if err := tenants.Delete(ctx, tid); isDeadlockError(err) {
			deadlocks.Add(1)
		} else if err != nil {
			t.Errorf("round %d: delete: %v", i, err)
		}
		for _, table := range []string{"tenants", "assets", "asset_port_queue", "asset_domain_queue", "dash_dirty_assets", "dash_dirty_parked",
			"asset_ports", "asset_domain_memberships", "dash_asset_state"} {
			col := "tenant_id"
			if table == "tenants" {
				col = "id"
			}
			var left int
			if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s = $1`, table, col), tid.String()).Scan(&left); err != nil {
				t.Fatal(err)
			}
			if left != 0 {
				t.Errorf("round %d: %d rows left in %s", i, left, table)
			}
		}
	}
	// The organization that stays is not held back.
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		var waiting int
		if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM asset_port_queue WHERE tenant_id = $1)
			+ (SELECT count(*) FROM asset_domain_queue WHERE tenant_id = $1)`, kept.String()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Errorf("%d assets of the other organization still wait", waiting)
			break
		}
	}
	close(stop)
	wg.Wait()
	if n := deadlocks.Load(); n != 0 {
		t.Errorf("%d deadlocks in %d rounds", n, rounds)
	}
	other.Range(func(k, v any) bool { t.Errorf("%v: %v", k, v); return true })
}

// While an organization is being deleted a worker leaves its rows alone, and
// if the deletion fails they are still queued.
func TestOrganizationDelete_WorkersSkipIt_DB(t *testing.T) {
	// A batch claims any organization's rows: on the shared database also those
	// of a test elsewhere that is deleting its organization.
	db := testdb.PrivateDatabase(t, "queue_skip", "../../../migrations")
	ctx := context.Background()
	d := &DB{DB: db}
	tid := seedQueuedOrganization(ctx, t, db, 3)
	queued := func() (n int) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM asset_port_queue WHERE tenant_id = $1) + (SELECT count(*) FROM asset_domain_queue WHERE tenant_id = $1)
			+ (SELECT count(*) FROM dash_dirty_assets WHERE tenant_id = $1)`, tid.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	drain := func() {
		t.Helper()
		for range 5 {
			if _, err := NewAssetPortRepository(d).ProcessQueue(ctx, 1000, 10*time.Second); err != nil {
				t.Fatal(err)
			}
			if _, err := NewAssetDomainMembershipRepository(d).ProcessQueue(ctx, 1000, 10*time.Second); err != nil {
				t.Fatal(err)
			}
			if _, err := NewDashboardFactsRepository(d).ProcessDirty(ctx, tid, dashboardfact.DirtyClaim{Limit: 1000}, 10*time.Second); err != nil {
				t.Fatal(err)
			}
		}
	}
	before := queued()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockOrganizationForDelete(ctx, tx, tid.String()); err != nil {
		t.Fatal(err)
	}
	drain()
	facts := NewDashboardFactsRepository(d)
	if _, err := facts.StartRun(ctx, tid, dashboardfact.RunRequested); err != nil {
		t.Fatal(err)
	}
	if _, err := facts.RunStep(ctx, tid, 10); !errors.Is(err, dashboardfact.ErrOrganizationDeleting) {
		t.Fatalf("a full run steps through an organization being deleted: %v", err)
	}
	if n := queued(); n != before || before == 0 {
		t.Fatalf("%d rows queued during the deletion, want the %d from before", n, before)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	drain()
	if n := queued(); n != 0 {
		t.Fatalf("%d rows still queued after the deletion failed", n)
	}
}

// A deadlock with anything else is tried again once, so "Delete now" does not
// answer an error for it.
func TestOrganizationDelete_TriesAgainAfterADeadlock_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	tid := seedQueuedOrganization(ctx, t, db, 1)

	// An administrator: only one may set deadlock_timeout.
	other, err := testdb.OpenAdmin(t).BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback() }()
	// The other transaction holds an asset and waits longer before it looks for
	// a deadlock, so the delete is the one Postgres aborts.
	if _, err := other.ExecContext(ctx, `SET LOCAL deadlock_timeout = '60s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := other.ExecContext(ctx, `SELECT 1 FROM assets WHERE tenant_id = $1 FOR UPDATE`, tid.String()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- NewTenantRepository(&DB{DB: db}).Delete(ctx, tid) }()
	for waiting := false; !waiting; time.Sleep(20 * time.Millisecond) {
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'DELETE FROM tenants%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	// It now asks for the organization the delete holds.
	if _, err := other.ExecContext(ctx, `INSERT INTO asset_groups (id, tenant_id, name) VALUES (gen_random_uuid(), $1, 'late')`, tid.String()); err != nil {
		t.Fatalf("the other transaction was aborted instead: %v", err)
	}
	if err := other.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("delete: %v", err)
	}
	var left bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1)`, tid.String()).Scan(&left); err != nil || left {
		t.Fatalf("the organization is still there (%v)", err)
	}
}
