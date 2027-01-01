package integration

import (
	"context"
	"errors"
	"fmt"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The group page's breakdowns used to be worked out in the browser from the
// first 100 members and findings. They are counted over every member the
// reader may see, before and after the dashboard facts are built.
func TestAssetGroupBreakdown_CountsEveryMember(t *testing.T) {
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	pg := &postgres.DB{DB: db}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tenant, other := createTestTenant(t, db, "breakdown"), createTestTenant(t, db, "breakdown-other")
	group := shared.NewID()
	t.Cleanup(func() {
		for _, tn := range []shared.ID{tenant, other} {
			for _, q := range []string{
				`DELETE FROM user_accessible_assets WHERE tenant_id = $1`,
				`DELETE FROM asset_group_members WHERE asset_group_id IN (SELECT id FROM asset_groups WHERE tenant_id = $1)`,
				`DELETE FROM asset_groups WHERE tenant_id = $1`,
				`DELETE FROM findings WHERE tenant_id = $1`,
				`DELETE FROM assets WHERE tenant_id = $1`,
				`DELETE FROM tenants WHERE id = $1`,
			} {
				_, _ = db.ExecContext(ctx, q, tn.String())
			}
		}
	})
	exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'Large')`, group.String(), tenant.String())

	// 150 members; the critical finding is on member number 140.
	ids := make([]shared.ID, 150)
	for i := range ids {
		ids[i] = shared.NewID()
		kind := "host"
		if i == 139 {
			kind = "domain"
		}
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, $3, $4, 'active')`,
			ids[i].String(), tenant.String(), fmt.Sprintf("m%03d.breakdown.example.com", i), kind)
		exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, group.String(), ids[i].String())
	}
	finding := func(asset shared.ID, severity, status string) {
		exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			VALUES ($1, $2, 'sast', 'test', 'm', $3, $4, $5)`, tenant.String(), asset.String(), severity, shared.NewID().String(), status)
	}
	finding(ids[139], "critical", "new")
	finding(ids[0], "high", "new")
	finding(ids[0], "medium", "resolved")

	admin, narrow := seedActUser(t, db), seedActUser(t, db)
	for _, id := range ids[:2] {
		exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			narrow.String(), tenant.String(), id.String())
	}
	svc := assetapp.NewAssetGroupService(postgres.NewAssetGroupRepository(pg), logger.NewNop())
	svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(pg), func(ctx context.Context) datascope.Caller {
		c, _ := ctx.Value(actCallerKey{}).(datascope.Caller)
		return c
	}, logger.NewNop()))

	check := func(stage string) {
		t.Helper()
		full, err := svc.GetGroupBreakdown(asCaller(ctx, datascope.Caller{UserID: admin.String(), IsAdmin: true}), tenant.String(), group)
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		if got, want := fmt.Sprint(full.AssetsByType, full.FindingsBySeverity), "map[domain:1 host:149] map[critical:1 high:1]"; got != want {
			t.Errorf("%s: full reader = %s, want %s", stage, got, want)
		}
		own, err := svc.GetGroupBreakdown(asCaller(ctx, datascope.Caller{UserID: narrow.String()}), tenant.String(), group)
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		if got, want := fmt.Sprint(own.AssetsByType, own.FindingsBySeverity), "map[host:2] map[high:1]"; got != want {
			t.Errorf("%s: narrow reader = %s, want %s", stage, got, want)
		}
		_, err = svc.GetGroupBreakdown(asCaller(ctx, datascope.Caller{UserID: admin.String(), IsAdmin: true}), other.String(), group)
		if !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("%s: another organization's read = %v, want not found", stage, err)
		}
	}
	check("counted live")
	if _, err := postgres.NewDashboardFactsRepository(pg).RebuildTenant(ctx, tenant, 0); err != nil {
		t.Fatal(err)
	}
	check("from the facts")
}
