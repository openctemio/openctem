package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A dependency link joins two packages of one asset of one organization; the
// database refuses every other pair, also when both rows exist. The check reads
// the two packages by key, not the asset's whole list.
//
// DB-gated: needs DATABASE_URL pointing at a scratch database.
func TestDependencyEdgeCheck(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	link := func(tenant, asset shared.ID) string {
		product, version := testdb.SeedPackageVersion(t, db, tenant.String(), "pkg:npm/edge-"+shared.NewID().String()+"@1.0.0")
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO asset_software (id, tenant_id, asset_id, product_id, software_version_id, source, confidence)
			VALUES ($1,$2,$3,$4,$5,'package',100)`, id, tenant.String(), asset.String(), product, version)
		return id
	}
	a, b, x := seedTestAsset(ctx, t, db, tenant), seedTestAsset(ctx, t, db, tenant), seedTestAsset(ctx, t, db, other)
	a1, a2, b1, b2, x1, x2 := link(tenant, a), link(tenant, a), link(tenant, b), link(tenant, b), link(other, x), link(other, x)

	const insertEdge = `INSERT INTO asset_software_edges (tenant_id, asset_id, parent_id, child_id) VALUES ($1,$2,$3,$4)`
	for _, c := range []struct {
		name          string
		parent, child string
		ok            bool
	}{
		{"same asset", a1, a2, true},
		{"child on another asset", a1, b1, false},
		{"parent on another asset", b1, a1, false},
		{"both on another asset", b1, b2, false},
		{"child of another organization", a1, x1, false},
		{"parent of another organization", x1, a1, false},
		{"both of another organization", x1, x2, false},
		{"child does not exist", a1, shared.NewID().String(), false},
		{"a package under itself", a1, a1, false},
	} {
		for _, op := range []string{"insert", "update"} {
			t.Run(op+" "+c.name, func(t *testing.T) {
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback() }()
				if op == "insert" {
					_, err = tx.ExecContext(ctx, insertEdge, tenant.String(), a.String(), c.parent, c.child)
				} else {
					if _, err := tx.ExecContext(ctx, insertEdge, tenant.String(), a.String(), a2, a1); err != nil {
						t.Fatal(err)
					}
					_, err = tx.ExecContext(ctx, `UPDATE asset_software_edges SET parent_id = $1, child_id = $2
						WHERE parent_id = $3 AND child_id = $4`, c.parent, c.child, a2, a1)
				}
				if (err == nil) != c.ok {
					t.Errorf("accepted = %v (%v), want %v", err == nil, err, c.ok)
				}
			})
		}
	}

	const packages, edges, maxReads = 400, 50, 500 // two packages per link, read by the check and by the foreign keys
	migrator := testdb.OpenMigrator(t)
	analyze := func() {
		t.Helper()
		// ANALYZE skips a table its role does not own, so the migrator runs it.
		mustExec(t, migrator, `ANALYZE asset_software`)
	}
	// noAnalyze keeps autovacuum from analyzing the table on its own time until
	// the returned function is called: it skips a table that is locked like
	// this. Rows can still be written.
	noAnalyze := func(t *testing.T) func() {
		tx, err := migrator.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		release := func() { _ = tx.Rollback() }
		t.Cleanup(release)
		if _, err := tx.ExecContext(ctx, `LOCK TABLE asset_software IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		return release
	}
	// session is one connection of its own: a session that ran the check before
	// keeps the plans it made then.
	session := func(t *testing.T) *sql.Conn {
		conn, err := openGroupsDB(t).Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	fill := func(t *testing.T, asset shared.ID) []string {
		ids := make([]string, packages)
		product, _ := testdb.SeedPackageVersion(t, db, tenant.String(), "pkg:npm/big-"+shared.NewID().String()+"@1.0.0")
		for i := range ids {
			ids[i] = shared.NewID().String()
			version := shared.NewID().String()
			mustExec(t, db, `INSERT INTO software_versions (id, product_id, tenant_id, raw) VALUES ($1,$2,$3,$4)`, version, product, tenant.String(), version)
			mustExec(t, db, `INSERT INTO asset_software (id, tenant_id, asset_id, product_id, software_version_id, source, confidence)
				VALUES ($1,$2,$3,$4,$5,'package',100)`, ids[i], tenant.String(), asset.String(), product, version)
		}
		return ids
	}
	// reads links the first package to the last ones, undoes it, and returns
	// the package rows read by index and by scan.
	reads := func(t *testing.T, conn *sql.Conn, asset shared.ID, ids []string) (indexed, scanned int) {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		// The view also counts what the session read before and has not
		// reported yet, so the difference is taken.
		count := func() (indexed, scanned int) {
			if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(idx_tup_fetch), 0), COALESCE(sum(seq_tup_read), 0)
				FROM pg_stat_xact_user_tables WHERE relid = 'asset_software'::regclass`).Scan(&indexed, &scanned); err != nil {
				t.Fatal(err)
			}
			return indexed, scanned
		}
		indexedBefore, scannedBefore := count()
		for _, child := range ids[len(ids)-edges:] {
			if _, err := tx.ExecContext(ctx, insertEdge, tenant.String(), asset.String(), ids[0], child); err != nil {
				t.Fatal(err)
			}
		}
		indexed, scanned = count()
		return indexed - indexedBefore, scanned - scannedBefore
	}
	set := func(t *testing.T, conn *sql.Conn, settings string) {
		if _, err := conn.ExecContext(ctx, settings); err != nil {
			t.Fatal(err)
		}
	}

	// The cost of one link does not grow with the asset's packages.
	t.Run("reads by key", func(t *testing.T) {
		big := seedTestAsset(ctx, t, db, tenant)
		analyze() // the statistics are from before the asset, as in an import
		noAnalyze(t)
		ids := fill(t, big)
		conn := session(t)
		set(t, conn, `SET enable_seqscan = off`) // a small table is read whole otherwise
		if indexed, scanned := reads(t, conn, big, ids); indexed+scanned > maxReads {
			t.Errorf("%d links of an asset with %d packages read %d package rows by index and %d by scan, want at most %d",
				edges, packages, indexed, scanned, maxReads)
		}
	})

	// A session whose plan was made while the table was small enough to be read
	// whole keeps it when the table grows, but only until the next ANALYZE.
	t.Run("a plan from a small table ends with ANALYZE", func(t *testing.T) {
		grown := seedTestAsset(ctx, t, db, tenant)
		conn := session(t)
		release := noAnalyze(t)
		// The tests share the table, so its size is not ours to choose: these
		// settings give the plan a small table gets. A change of settings does
		// not make a kept plan anew.
		set(t, conn, `SET enable_indexscan = off; SET enable_indexonlyscan = off; SET enable_bitmapscan = off`)
		for range 10 { // more than the five runs after which a plan is kept
			tx, err := conn.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.ExecContext(ctx, insertEdge, tenant.String(), a.String(), a1, a2)
			_ = tx.Rollback()
			if err != nil {
				t.Fatal(err)
			}
		}
		ids := fill(t, grown)
		set(t, conn, `RESET enable_indexscan; RESET enable_indexonlyscan; RESET enable_bitmapscan; SET enable_seqscan = off`)
		if _, scanned := reads(t, conn, grown, ids); scanned <= maxReads {
			t.Fatalf("read %d package rows by scan: no plan was kept, so the rest would prove nothing", scanned)
		}
		release()
		analyze()
		if indexed, scanned := reads(t, conn, grown, ids); indexed+scanned > maxReads {
			t.Errorf("after ANALYZE, %d links of an asset with %d packages read %d package rows by index and %d by scan, want at most %d",
				edges, packages, indexed, scanned, maxReads)
		}
	})
}
