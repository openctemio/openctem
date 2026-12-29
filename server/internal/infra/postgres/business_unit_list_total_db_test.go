package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/businessunit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The page carries the total, so every page, also an empty one past the end,
// reports the same number: the units the reader may see.
func TestBusinessUnitList_TotalOnEveryPage(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewBusinessUnitRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	user := seedGroupsUser(ctx, t, db, "unit-total-"+shared.NewID().String()+"@example.com")
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		user.String(), tenant.String(), asset.String())
	for i, name := range []string{"a", "b", "c", "hidden"} {
		id := shared.NewID()
		exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tenant.String(), name)
		if i < 3 {
			exec(`INSERT INTO business_unit_assets (id, tenant_id, business_unit_id, asset_id) VALUES ($1, $2, $3, $4)`,
				shared.NewID().String(), tenant.String(), id.String(), asset.String())
		}
	}
	for _, c := range []struct {
		who   string
		scope *shared.DataScope
		total int64
	}{
		{"everything", nil, 4},
		{"one asset", &shared.DataScope{TenantID: tenant, UserID: user}, 3},
	} {
		for page, rows := range map[int]int{1: 2, 2: int(c.total) - 2, 9: 0} {
			res, err := repo.List(ctx, businessunit.Filter{TenantID: &tenant, DataScope: c.scope}, pagination.New(page, 2))
			if err != nil {
				t.Fatal(err)
			}
			if res.Total != c.total || len(res.Data) != rows {
				t.Errorf("%s, page %d: %d rows of %d, want %d of %d", c.who, page, len(res.Data), res.Total, rows, c.total)
			}
		}
	}
}
