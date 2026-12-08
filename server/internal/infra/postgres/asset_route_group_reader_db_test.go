package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The groups of an asset for routing rules: by id and lower-cased name,
// only groups of the asset's tenant, and nothing for another tenant asking.
func TestAssetRouteGroupReader_DB(t *testing.T) {
	dir := "../../../migrations"
	db := testdb.PrivateDatabase(t, "asset_route_groups", dir)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tenantA, tenantB := shared.NewID(), shared.NewID()
	for _, tid := range []shared.ID{tenantA, tenantB} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tid.String(), "t-"+tid.String())
	}
	asset, lone := shared.NewID(), shared.NewID()
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'pay.example.com', 'domain', 'active')`, asset.String(), tenantA.String())
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'lone.example.com', 'domain', 'active')`, lone.String(), tenantA.String())
	mine, theirs := shared.NewID(), shared.NewID()
	exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, ' Payments ')`, mine.String(), tenantA.String())
	exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'Theirs')`, theirs.String(), tenantB.String())
	exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, mine.String(), asset.String())
	// A forged membership in another tenant's group is never read.
	exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, theirs.String(), asset.String())

	r := NewAssetRouteGroupReader(&DB{DB: db})
	ctx := context.Background()
	keys, err := r.AssetGroupKeys(ctx, tenantA, asset)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys, []string{mine.String(), "payments"}) {
		t.Fatalf("keys = %v, want [%s payments]", keys, mine)
	}
	if keys, err := r.AssetGroupKeys(ctx, tenantA, lone); err != nil || len(keys) != 0 {
		t.Fatalf("asset without groups: %v %v", keys, err)
	}
	if keys, err := r.AssetGroupKeys(ctx, tenantB, asset); err != nil || len(keys) != 0 {
		t.Fatalf("tenant B reading tenant A's asset: %v %v", keys, err)
	}
}
