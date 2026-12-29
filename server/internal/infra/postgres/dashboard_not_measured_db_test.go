package postgres

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A share, an average or a median of nothing is not measured (null), never 0:
// 0 stale assets of none would read as on target.
func TestDashboard_NothingToMeasureIsNull_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewDashboardRepository(db)

	figures := func(tenant shared.ID, scope *shared.DataScope) map[string]any {
		t.Helper()
		out := map[string]any{}
		q, err := repo.GetDataQualityScorecard(ctx, tenant, scope)
		if err != nil {
			t.Fatal(err)
		}
		s, err := repo.GetExecutiveSummary(ctx, tenant, scope, scope, 30)
		if err != nil {
			t.Fatal(err)
		}
		p, err := repo.GetProcessMetrics(ctx, tenant, scope, 90)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []any{q, s, p} {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(b, &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	check := func(name string, got map[string]any, want map[string]any) {
		t.Helper()
		for k, w := range want {
			v, present := got[k]
			if !present {
				t.Errorf("%s: %s is missing, a client reads it as unknown field", name, k)
			}
			if v != w {
				t.Errorf("%s: %s = %v, want %v", name, k, v, w)
			}
		}
	}

	empty := seedTestTenant(ctx, t, db)
	check("no assets", figures(empty, nil), map[string]any{
		"asset_ownership_pct": nil, "finding_evidence_pct": nil, "median_last_seen_days": nil,
		"deduplication_rate": nil, "median_last_seen_age_hours": nil, "stale_asset_pct": nil,
		"risk_score_current": nil, "risk_score_change": nil, "regression_rate_pct": nil,
		"approval_avg_hours": nil, "retest_avg_hours": nil, "stale_assets_pct": nil, "avg_time_to_assign_hours": nil,
		"total_assets": 0.0, "stale_assets": 0.0, "findings_total": 0.0,
	})

	// One asset just seen, never scanned: shares are measured, its risk is not.
	tenant := seedTestTenant(ctx, t, db)
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)
	if _, err := db.ExecContext(ctx, `UPDATE assets SET last_seen = NOW(), risk_score = 0 WHERE id = $1`, asset.String()); err != nil {
		t.Fatal(err)
	}
	check("never scanned", figures(tenant, nil), map[string]any{
		"stale_asset_pct": 0.0, "stale_assets_pct": 0.0, "deduplication_rate": 0.0,
		"finding_evidence_pct": nil, "risk_score_current": nil,
	})

	// Scanned and clean: a risk of 0 is a measurement.
	if _, err := db.ExecContext(ctx, `INSERT INTO asset_attribute_freshness (tenant_id, asset_id, class, observed_at, source)
		VALUES ($1, $2, 'ports', NOW(), 't')`, tenant.String(), asset.String()); err != nil {
		t.Fatal(err)
	}
	check("scanned, no risk", figures(tenant, nil), map[string]any{"risk_score_current": 0.0, "risk_score_change": nil})

	// A member who sees no asset gets no figure of the others.
	member := &shared.DataScope{TenantID: tenant, UserID: shared.NewID()}
	check("member without assets", figures(tenant, member), map[string]any{
		"asset_ownership_pct": nil, "stale_asset_pct": nil, "deduplication_rate": nil, "risk_score_current": nil,
	})
}
