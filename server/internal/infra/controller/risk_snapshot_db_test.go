package controller

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The daily risk snapshot counts active exposures per tenant. The exposures
// of a soft-deleted asset are history, not active work (owner decision O3):
// they are not counted, and another tenant's count is its own.
func TestRiskSnapshot_ActiveExposuresSkipDeletedAssets_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping risk snapshot DB test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	tenant, other := shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{tenant, other} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'risk snapshot test', $2)`, id.String(), "rs-"+id.String())
	}
	t.Cleanup(func() {
		for _, id := range []shared.ID{tenant, other} {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
		}
	})
	asset := func(tenantID shared.ID, deleted bool) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, deleted_at)
		      VALUES ($1, $2, $3, 'host', CASE WHEN $4 THEN NOW() END)`,
			id.String(), tenantID.String(), "rs-"+id.String(), deleted)
		exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, severity, state, title, fingerprint, source)
		      VALUES ($1, $2, 'port_open', 'high', 'active', 'open port', $3, 'test')`,
			tenantID.String(), id.String(), "rs-"+id.String())
		return id
	}
	asset(tenant, false)
	asset(tenant, true)
	asset(other, false)

	if _, err := NewRiskSnapshotController(db, logger.NewNop()).Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	for id, want := range map[shared.ID]int{tenant: 1, other: 1} {
		var got int
		if err := db.QueryRowContext(ctx,
			`SELECT exposures_active FROM risk_snapshots WHERE tenant_id = $1 AND snapshot_date = (now() AT TIME ZONE 'UTC')::date`,
			id.String()).Scan(&got); err != nil {
			t.Fatalf("read snapshot: %v", err)
		}
		if got != want {
			t.Errorf("tenant %s exposures_active = %d, want %d", id, got, want)
		}
	}
}

// A tenant deleted while Reconcile runs is skipped, not a foreign key error
// that fails every other tenant's snapshot (seen when tests delete tenants
// concurrently; a live tenant deletion during the nightly run is the same).
func TestRiskSnapshot_TenantDeletedDuringReconcile_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping risk snapshot DB test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	doomed := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'risk snapshot race', $2)`,
		doomed.String(), "rs-race-"+doomed.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, doomed.String())
	})

	// Delete the tenant in an open transaction, start Reconcile (its snapshot
	// still sees the tenant), then commit the delete.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, doomed.String()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := NewRiskSnapshotController(db, logger.NewNop()).Reconcile(ctx)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond) // let Reconcile reach the locked row
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Reconcile failed on a tenant deleted mid-run: %v", err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM risk_snapshots WHERE tenant_id = $1`, doomed.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("a snapshot was written for the deleted tenant")
	}
}

// The snapshot of a day leaves out assets that are out of scope: an
// organization that also has hidden assets gets the same row as one that has
// only the others.
func TestRiskSnapshot_LeavesOutOfScopeOut_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "snapshot_scope", "../../../migrations")
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	plain, hiding := shared.NewID(), shared.NewID()
	for _, x := range []struct {
		tenant shared.ID
		hidden bool
	}{{plain, false}, {hiding, false}, {hiding, true}} {
		id, kind, score := shared.NewID().String(), any(nil), 40
		if x.hidden {
			kind, score = "retired", 95
		} else {
			if x.tenant == hiding {
				kind = "do_not_scan" // counts as if it had no reason
			}
			exec(`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'snapshot', 'snap-' || $1::text)`, x.tenant.String())
		}
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, risk_score, out_of_scope_kind, out_of_scope_since)
		      VALUES ($1::uuid, $2, $1::text || '.example.com', 'host', $3, $4::text, CASE WHEN $4::text IS NOT NULL THEN now() END)`, id, x.tenant.String(), score, kind)
		if !x.hidden { // only the visible asset has an owner
			exec(`WITH g AS (INSERT INTO groups (id, tenant_id, name, slug, group_type) VALUES (gen_random_uuid(), $1::uuid, 'team', 'team-' || $1::text, 'team') RETURNING id)
			      INSERT INTO asset_owners (asset_id, group_id, ownership_type) SELECT $2, id, 'primary' FROM g`, x.tenant.String(), id)
		}
		exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint)
		      VALUES (gen_random_uuid(), $1, $2::uuid, 'dast', 'tool', 'm', 'high', 'new', 'snap-' || $2::text)`, x.tenant.String(), id)
		exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, severity, state, title, fingerprint, source)
		      VALUES ($1, $2::uuid, 'port_open', 'high', 'active', 'open port', 'snap-' || $2::text, 'test')`, x.tenant.String(), id)
	}
	if _, err := NewRiskSnapshotController(db, logger.NewNop()).Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	want := fmt.Sprint(1, 40.0, 40.0, 1, 1, 100.0)
	for name, id := range map[string]shared.ID{"without hidden assets": plain, "with hidden assets": hiding} {
		var n, open, active int
		var avg, top, owned float64
		if err := db.QueryRowContext(ctx, `SELECT count(*) OVER (), risk_score_avg,
			risk_score_max, findings_open, exposures_active, asset_ownership_pct FROM risk_snapshots WHERE tenant_id = $1`,
			id.String()).Scan(&n, &avg, &top, &open, &active, &owned); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(n, avg, top, open, active, owned); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}
