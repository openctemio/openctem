package postgres

import (
	"context"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The score is one number for everybody. The explanation says when it counts
// findings the person may not open, and only then.
func TestAssetRiskExplanation_SaysWhenTheScoreCountsHiddenFindings_DB(t *testing.T) {
	f := newVisFixture(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}
	// pen has one published pentest finding and nothing else; draft only an
	// unpublished one.
	pen, draft := seedAsset(ctx, t, f.db, f.tenant), seedAsset(ctx, t, f.db, f.tenant)
	for a, status := range map[shared.ID]string{pen: "confirmed", draft: "draft"} {
		id := seedFinding(ctx, t, f.db, f.tenant, a, "pentest", "critical", status)
		exec(`UPDATE findings SET pentest_campaign_id = (SELECT pentest_campaign_id FROM findings WHERE id = $2) WHERE id = $1`, id.String(), f.fPen.String())
		for _, u := range []shared.ID{f.restricted, f.tester} {
			exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
				u.String(), f.tenant.String(), a.String())
		}
	}

	pdb := &DB{DB: f.db}
	var caller datascope.Caller
	assets := NewAssetRepository(pdb)
	svc := assetapp.NewAssetService(assets, logger.NewNop())
	svc.SetRiskQueue(NewAssetRiskQueueRepository(pdb), assets)
	svc.SetDataScope(datascope.New(NewDataScopeRepository(pdb), func(context.Context) datascope.Caller { return caller }, logger.NewNop()))
	if err := svc.UpdateRiskScores(ctx, f.tenant, []shared.ID{pen, draft}); err != nil {
		t.Fatal(err)
	}

	outside, tester := datascope.Caller{UserID: f.restricted.String()}, datascope.Caller{UserID: f.tester.String()}
	admin := datascope.Caller{UserID: f.admin.String(), IsAdmin: true}
	explain := func(c datascope.Caller, a shared.ID) *assetapp.RiskExplanation {
		t.Helper()
		caller = c
		ex, err := svc.ExplainRisk(ctx, f.tenant.String(), a.String())
		if err != nil {
			t.Fatal(err)
		}
		return ex
	}
	for _, c := range []struct {
		name   string
		caller datascope.Caller
		asset  shared.ID
		want   bool
	}{
		{"outside the campaign", outside, pen, true},
		{"tester of the campaign", tester, pen, false},
		{"administrator", admin, pen, false},
		{"outside, unpublished only", outside, draft, false},
	} {
		ex := explain(c.caller, c.asset)
		if ex.CountsHiddenFindings != c.want {
			t.Errorf("%s: counts hidden findings = %v, want %v (score %d, breakdown %d)", c.name, ex.CountsHiddenFindings, c.want, ex.Asset.RiskScore(), ex.Breakdown.Score)
		}
	}
	if ex := explain(outside, pen); ex.Asset.RiskScore() == 0 || ex.Asset.RiskScore() != explain(admin, pen).Asset.RiskScore() {
		t.Errorf("score outside the campaign = %d, want the administrator's", ex.Asset.RiskScore())
	}
	// A stored score that is only out of date is not a hidden finding.
	exec(`UPDATE assets SET risk_score = 99 WHERE id = $1`, draft.String())
	if explain(outside, draft).CountsHiddenFindings {
		t.Error("an out-of-date score is reported as hidden findings")
	}
}
