package postgres

import (
	"context"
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

	// The cost of one link does not grow with the asset's packages.
	t.Run("reads by key", func(t *testing.T) {
		big := seedTestAsset(ctx, t, db, tenant)
		// The planner's statistics are from before the asset, as in an import.
		mustExec(t, db, `ANALYZE asset_software`)
		const packages, edges = 400, 50
		ids := make([]string, packages)
		product, _ := testdb.SeedPackageVersion(t, db, tenant.String(), "pkg:npm/big-"+shared.NewID().String()+"@1.0.0")
		for i := range ids {
			ids[i] = shared.NewID().String()
			version := shared.NewID().String()
			mustExec(t, db, `INSERT INTO software_versions (id, product_id, tenant_id, raw) VALUES ($1,$2,$3,$4)`, version, product, tenant.String(), version)
			mustExec(t, db, `INSERT INTO asset_software (id, tenant_id, asset_id, product_id, software_version_id, source, confidence)
				VALUES ($1,$2,$3,$4,$5,'package',100)`, ids[i], tenant.String(), big.String(), product, version)
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, `SET LOCAL enable_seqscan = off`); err != nil { // a small table is read whole otherwise
			t.Fatal(err)
		}
		for i := 1; i <= edges; i++ {
			if _, err := tx.ExecContext(ctx, insertEdge, tenant.String(), big.String(), ids[0], ids[i]); err != nil {
				t.Fatal(err)
			}
		}
		var indexed, scanned int
		if err := tx.QueryRowContext(ctx, `SELECT idx_tup_fetch, seq_tup_read FROM pg_stat_xact_user_tables
			WHERE relid = 'asset_software'::regclass`).Scan(&indexed, &scanned); err != nil {
			t.Fatal(err)
		}
		// Two packages per link, read once by the check and once by the foreign keys.
		if indexed+scanned > 10*edges {
			t.Errorf("%d links of an asset with %d packages read %d package rows by index and %d by scan, want at most %d",
				edges, packages, indexed, scanned, 10*edges)
		}
	})
}
