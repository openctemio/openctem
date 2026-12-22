package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A path runs entry -> middle -> database. What becomes of it when the middle
// is out of scope depends on the reason: an asset excluded from scanning still
// exists, so the path stays with a marked step; one that is not ours, retired
// or archived is gone, and the path ends there. It is never joined across.
// Requires DATABASE_URL.
func TestAttackPathsByOutOfScopeReason_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	pg := &DB{DB: db}
	for _, tc := range []struct {
		kind  any
		steps int // of the chain to the database; 0: not reachable
	}{{nil, 3}, {"do_not_scan", 3}, {"not_ours", 0}, {"retired", 0}, {"archived", 0}} {
		name := "in scope"
		if k, ok := tc.kind.(string); ok {
			name = k
		}
		t.Run(name, func(t *testing.T) {
			tenant := seedTestTenant(ctx, t, db)
			ids := map[string]string{}
			for _, n := range []string{"entry", "middle", "database"} {
				ids[n] = shared.NewID().String()
				exposure := "private"
				if n == "entry" {
					exposure = "public"
				}
				mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, status, exposure, criticality) VALUES ($1, $2, $3, 'host', 'active', $4, 'high')`,
					ids[n], tenant.String(), n, exposure)
			}
			for _, n := range []string{"middle", "database"} {
				mustExec(t, db, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, status, is_in_kev, fingerprint)
					VALUES ($1, $2, 'dast', 'tool', 'm', 'critical', 'new', true, $3)`, tenant.String(), ids[n], "path-"+ids[n])
			}
			for _, e := range [][2]string{{"entry", "middle"}, {"middle", "database"}} {
				mustExec(t, db, `INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type) VALUES ($1, $2, $3, 'has_access_to')`,
					tenant.String(), ids[e[0]], ids[e[1]])
			}
			mustExec(t, db, `UPDATE assets SET out_of_scope_kind = $2::text, out_of_scope_since = CASE WHEN $2::text IS NOT NULL THEN now() END WHERE id = $1`, ids["middle"], tc.kind)
			mustExec(t, db, `UPDATE findings SET asset_out_of_scope = $2 WHERE asset_id = $1`, ids["middle"], tc.kind != nil)

			svc := attack.NewSurfaceService(NewAssetRepository(pg), NewAssetRelationshipRepository(pg), logger.NewNop())
			svc.SetFindingRiskCounter(NewFindingRepository(pg))
			res, err := svc.GetExposureChains(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			steps, middleIsTarget := 0, false
			for _, c := range res.Chains {
				middleIsTarget = middleIsTarget || c.TargetID == ids["middle"]
				if c.TargetID != ids["database"] {
					continue
				}
				steps = len(c.Hops)
				for _, h := range c.Hops {
					if want := h.AssetID == ids["middle"] && tc.kind == "do_not_scan"; h.NotScanned != want {
						t.Errorf("step %s not_scanned = %v, want %v", h.Name, h.NotScanned, want)
					}
				}
			}
			if steps != tc.steps {
				t.Errorf("steps to the database: %d, want %d", steps, tc.steps)
			}
			if want := tc.kind == nil; middleIsTarget != want {
				t.Errorf("the middle is a target: %v, want %v", middleIsTarget, want)
			}
			nodes, err := NewAssetRepository(pg).ListAllNodes(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range nodes {
				if n.ID == ids["middle"] && tc.kind != nil && n.FindingCount != 0 {
					t.Errorf("findings of the middle counted: %d", n.FindingCount)
				}
			}
		})
	}
}
