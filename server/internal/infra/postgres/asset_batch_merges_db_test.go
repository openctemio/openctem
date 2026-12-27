package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The batch answers for each id what GetByID answers: the asset, the one it
// was merged into, or nothing for a deleted asset, an unknown id and
// everything of another organization.
func TestAssetsByIDsFollowingMerges_LikeGetByID_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetRepository(&DB{DB: db})
	own, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	alias := func(tenant, asset shared.ID) shared.ID {
		t.Helper()
		id := shared.NewID()
		exec(`INSERT INTO asset_aliases (tenant_id, alias_id, asset_id, alias_name) VALUES ($1, $2, $3, 'merged')`, tenant.String(), id.String(), asset.String())
		return id
	}
	live, survivor, deleted, foreign := seedTestAsset(ctx, t, db, own), seedTestAsset(ctx, t, db, own), seedTestAsset(ctx, t, db, own), seedTestAsset(ctx, t, db, other)
	mergedIntoDeleted := alias(own, deleted)
	exec(`UPDATE assets SET deleted_at = now() WHERE id = $1`, deleted.String())
	cases := []struct {
		name string
		id   shared.ID
		want shared.ID // zero: nothing
	}{
		{"an asset", live, live},
		{"the asset others were merged into", survivor, survivor},
		{"merged", alias(own, survivor), survivor},
		{"merged into the same asset", alias(own, survivor), survivor},
		{"deleted", deleted, shared.ID{}},
		{"merged into a deleted asset", mergedIntoDeleted, shared.ID{}},
		{"an asset of another organization", foreign, shared.ID{}},
		{"merged in another organization", alias(other, foreign), shared.ID{}},
		{"unknown", shared.NewID(), shared.ID{}},
	}
	ids := make([]shared.ID, 0, len(cases)+1)
	for _, c := range cases {
		ids = append(ids, c.id)
	}
	got, err := repo.GetByIDsFollowingMerges(ctx, own, append(ids, live))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			single, _ := repo.GetByID(ctx, own, c.id)
			var one, many shared.ID
			if single != nil {
				one = single.ID()
			}
			if a := got[c.id]; a != nil {
				many = a.ID()
				if a.TenantID() != own {
					t.Fatalf("an asset of organization %s", a.TenantID())
				}
			}
			if many != c.want || one != c.want {
				t.Fatalf("batch %s, single %s, want %s", many, one, c.want)
			}
		})
	}
	if len(got) != 4 {
		t.Fatalf("%d assets, want 4", len(got))
	}
	if none, err := repo.GetByIDsFollowingMerges(ctx, own, nil); err != nil || len(none) != 0 {
		t.Fatalf("no ids: %d assets, %v", len(none), err)
	}
}
