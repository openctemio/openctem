package asset_test

import (
	"context"
	"testing"
	"time"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A person sets a stale asset active: the next lifecycle run leaves it alone
// for the days the organization set, then it counts again.
// Requires DATABASE_URL.
func TestReactivatedAsset_StaysActiveThroughTheLifecycleRun(t *testing.T) {
	h := newLifecycleHarness(t)
	if h == nil {
		return
	}
	ctx := context.Background()
	db := &postgres.DB{DB: h.db}
	repo := postgres.NewAssetRepository(db)
	svc := assetapp.NewAssetService(repo, logger.NewNop())
	svc.SetLifecycleRepository(repo)
	svc.SetAttributeSources(nil, postgres.NewTenantRepository(db))

	tenant, off := h.tenant(""), h.tenant("")
	h.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{asset_lifecycle,manual_reactivation_grace_days}', '20') WHERE id = $1`, tenant.String())
	h.exec(`UPDATE tenants SET settings = jsonb_set(settings, '{asset_lifecycle,enabled}', 'false') WHERE id = $1`, off.String())
	run := func() {
		t.Helper()
		if rep, err := h.w.Run(ctx, tenant, false); err != nil || rep.Skipped {
			t.Fatalf("run: %+v (%v)", rep, err)
		}
	}
	pausedDays := func(id shared.ID) int {
		t.Helper()
		var d *time.Time
		if err := h.db.QueryRowContext(ctx, `SELECT lifecycle_paused_until FROM assets WHERE id = $1`, id.String()).Scan(&d); err != nil {
			t.Fatal(err)
		}
		if d == nil {
			return 0
		}
		return int(time.Until(*d).Hours()/24 + 0.5)
	}

	one, bulk, snoozed, untouched := h.asset(tenant, "one.example.com", "sensor", 40), h.asset(tenant, "bulk.example.com", "sensor", 40),
		h.asset(tenant, "snoozed.example.com", "sensor", 40), h.asset(tenant, "untouched.example.com", "sensor", 40)
	run()
	for _, id := range []shared.ID{one, bulk, snoozed, untouched} {
		if s := h.status(id); s != "stale" {
			t.Fatalf("before: %q, want stale", s)
		}
	}
	h.exec(`UPDATE assets SET lifecycle_paused_until = now() + interval '90 days' WHERE id = $1`, snoozed.String())

	if _, err := svc.ActivateAsset(ctx, tenant.String(), one.String(), assetapp.StatusChangeBy{}); err != nil {
		t.Fatal(err)
	}
	if res, err := svc.BulkUpdateAssetStatus(ctx, tenant.String(), assetapp.BulkUpdateAssetStatusInput{
		AssetIDs: []string{bulk.String(), snoozed.String()}, Status: "active"}); err != nil || res.Updated != 2 {
		t.Fatalf("bulk: %+v (%v)", res, err)
	}
	run()
	for name, c := range map[string]struct {
		id     shared.ID
		status string
		days   int
	}{
		"set active":              {one, "active", 20},
		"set active in bulk":      {bulk, "active", 20},
		"a longer pause is kept":  {snoozed, "active", 90},
		"not touched by a person": {untouched, "stale", 0},
	} {
		if s, d := h.status(c.id), pausedDays(c.id); s != c.status || d != c.days {
			t.Errorf("%s: %s, paused %d days, want %s and %d", name, s, d, c.status, c.days)
		}
	}
	// The days are over: the asset counts like any other.
	h.exec(`UPDATE assets SET lifecycle_paused_until = now() - interval '1 minute' WHERE id = $1`, one.String())
	run()
	if s := h.status(one); s != "stale" {
		t.Errorf("after the days: %q, want stale", s)
	}
	// No pause where nothing is retired automatically, and none for an asset
	// that was active already or leaves the inventory.
	idle, active, gone := h.asset(off, "idle.example.com", "sensor", 40), h.asset(tenant, "active.example.com", "sensor", 1), h.asset(tenant, "gone.example.com", "sensor", 1)
	h.exec(`UPDATE assets SET status = 'stale' WHERE id = $1`, idle.String())
	if _, err := svc.ActivateAsset(ctx, off.String(), idle.String(), assetapp.StatusChangeBy{}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ActivateAsset(ctx, tenant.String(), active.String(), assetapp.StatusChangeBy{}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BulkUpdateAssetStatus(ctx, tenant.String(), assetapp.BulkUpdateAssetStatusInput{AssetIDs: []string{gone.String()}, Status: "archived"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []shared.ID{idle, active, gone} {
		if d := pausedDays(id); d != 0 {
			t.Errorf("paused %d days, want none", d)
		}
	}
}
