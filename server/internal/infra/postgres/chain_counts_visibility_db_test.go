package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatmodel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type chainCallerKey struct{}

// The counts behind exposure chains and attack paths follow the findings
// list: a pentest finding counts for the members of its campaign only. All
// callers read through one service, so its cache is shared between them.
func TestChainCounts_FollowFindingVisibility_DB(t *testing.T) {
	f := newVisFixture(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}
	// only: internet-facing, with nothing dangerous but one published pentest
	// finding. assetIn also has an ordinary critical finding and a draft.
	only := seedAsset(ctx, t, f.db, f.tenant)
	exec(`UPDATE assets SET exposure = 'public' WHERE id = ANY($1::uuid[])`, "{"+only.String()+","+f.assetIn.String()+"}")
	pen := seedFinding(ctx, t, f.db, f.tenant, only, "pentest", "critical", "confirmed")
	exec(`UPDATE findings SET pentest_campaign_id = (SELECT pentest_campaign_id FROM findings WHERE id = $2) WHERE id = $1`, pen.String(), f.fPen.String())
	for _, u := range []shared.ID{f.restricted, f.tester, f.client} {
		for _, a := range []shared.ID{only, f.assetIn} {
			exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary') ON CONFLICT DO NOTHING`,
				u.String(), f.tenant.String(), a.String())
		}
	}
	drafts := 0
	if vulnerability.IsOpenStatus("draft") {
		drafts = 1
	}

	pdb := &DB{DB: f.db}
	enforcer := datascope.New(NewDataScopeRepository(pdb), func(ctx context.Context) datascope.Caller {
		c, _ := ctx.Value(chainCallerKey{}).(datascope.Caller)
		return c
	}, logger.NewNop())
	svc := attack.NewSurfaceService(NewAssetRepository(pdb), NewAssetRelationshipRepository(pdb), logger.NewNop())
	svc.SetFindingRiskCounter(NewFindingRepository(pdb))
	svc.SetDataScope(enforcer)

	model := shared.NewID()
	exec(`INSERT INTO threat_models (id, tenant_id, scope_type, name) VALUES ($1, $2, 'tenant', 'old')`, model.String(), f.tenant.String())
	// Stored by an earlier version: a threat that rests on the pentest finding,
	// one that exists because of it, and one everybody may see.
	exec(`INSERT INTO threat_model_threats (tenant_id, threat_model_id, target_asset_id, hop_asset_id, hop_index, status, evidence_finding_id)
		VALUES ($1, $2, $3, $3, 0, 'open', $4), ($1, $2, $3, $3, 1, 'theoretical', NULL), ($1, $2, $5, $5, 2, 'open', $6)`,
		f.tenant.String(), model.String(), only.String(), pen.String(), f.assetIn.String(), f.fIn.String())
	threats := NewThreatModelRepository(pdb)

	type want struct{ in, only, threats int }
	cases := []struct {
		name   string
		caller datascope.Caller
		want   want
	}{
		{"administrator", datascope.Caller{UserID: f.admin.String(), IsAdmin: true}, want{2 + drafts, 1, 3}},
		{"not in the campaign", datascope.Caller{UserID: f.restricted.String()}, want{1, 0, 1}},
		{"tester of the campaign", datascope.Caller{UserID: f.tester.String()}, want{2 + drafts, 1, 3}},
		{"client of the campaign", datascope.Caller{UserID: f.client.String()}, want{2, 1, 3}},
		{"not in the campaign, again", datascope.Caller{UserID: f.restricted.String()}, want{1, 0, 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.WithValue(ctx, chainCallerKey{}, c.caller)
			chains, err := svc.ExposureChainsForCaller(ctx, f.tenant)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]int{}
			for _, ch := range chains.Chains {
				got[ch.TargetID] = ch.CriticalCount
			}
			if got[f.assetIn.String()] != c.want.in || got[only.String()] != c.want.only {
				t.Errorf("chains: critical = %d and %d, want %d and %d", got[f.assetIn.String()], got[only.String()], c.want.in, c.want.only)
			}
			if _, shown := got[only.String()]; shown != (c.want.only > 0) {
				t.Errorf("chain to the asset with only a pentest finding shown = %v", shown)
			}
			if chains.Summary.TotalChains != len(chains.Chains) {
				t.Errorf("total chains = %d for %d rows", chains.Summary.TotalChains, len(chains.Chains))
			}

			paths, err := svc.AttackPathScoresForCaller(ctx, f.tenant)
			if err != nil {
				t.Fatal(err)
			}
			counts := map[string]int{}
			for _, a := range paths.TopAssets {
				counts[a.AssetID] = a.FindingCount
			}
			if counts[f.assetIn.String()] != c.want.in || counts[only.String()] != c.want.only {
				t.Errorf("attack paths: findings = %d and %d, want %d and %d", counts[f.assetIn.String()], counts[only.String()], c.want.in, c.want.only)
			}

			scope, err := enforcer.Resolve(ctx, f.tenant)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := threats.ListThreats(enforcer.WithFindingViewer(ctx), f.tenant, model, threatmodel.ThreatFilter{DataScope: scope})
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != c.want.threats {
				t.Errorf("threats = %d, want %d", len(rows), c.want.threats)
			}
		})
	}

	facts, err := NewFindingRepository(pdb).ListThreatFindings(ctx, f.tenant, []shared.ID{only, f.assetIn})
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range facts {
		if fact.ID != f.fIn {
			t.Errorf("a threat model is built from the pentest finding %s", fact.ID)
		}
	}
}
