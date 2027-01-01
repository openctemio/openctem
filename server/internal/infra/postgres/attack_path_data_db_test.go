package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Which findings and assets count on an attack path: entry (internet-facing)
// reaches middle, middle reaches database. A finding that is not an exposure
// today (on a feature branch only, held for a check) never makes an asset a
// target or names a step; an archived or inactive asset is not on a path.
// Requires DATABASE_URL.
type pathDataFixture struct {
	db     *sql.DB
	pg     *DB
	tenant shared.ID
	ids    map[string]string
}

func newPathDataFixture(t *testing.T) *pathDataFixture {
	t.Helper()
	db := openSensorDB(t)
	f := &pathDataFixture{db: db, pg: &DB{DB: db}, ids: map[string]string{}}
	f.tenant = seedTestTenant(context.Background(), t, db)
	for _, n := range []string{"entry", "middle", "database"} {
		f.ids[n] = shared.NewID().String()
		exposure := "private"
		if n == "entry" {
			exposure = "public"
		}
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, status, exposure, criticality) VALUES ($1, $2, $3, 'host', 'active', $4, 'high')`,
			f.ids[n], f.tenant.String(), n, exposure)
	}
	for _, e := range [][2]string{{"entry", "middle"}, {"middle", "database"}} {
		mustExec(t, db, `INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type) VALUES ($1, $2, $3, 'has_access_to')`,
			f.tenant.String(), f.ids[e[0]], f.ids[e[1]])
	}
	return f
}

// finding adds an open finding to an asset and returns its id.
func (f *pathDataFixture) finding(t *testing.T, asset, source, severity string, kev bool) string {
	t.Helper()
	id := shared.NewID().String()
	mustExec(t, f.db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, is_in_kev, fingerprint)
		VALUES ($1, $2, $3, $4, 'tool', 'm', $5, 'new', $6, $7)`,
		id, f.tenant.String(), f.ids[asset], source, severity, kev, "path-data-"+id)
	return id
}

// targets returns the asset ids some exposure chain reaches.
func (f *pathDataFixture) targets(t *testing.T) map[string]bool {
	t.Helper()
	svc := attack.NewSurfaceService(NewAssetRepository(f.pg), NewAssetRelationshipRepository(f.pg), logger.NewNop())
	svc.SetFindingRiskCounter(NewFindingRepository(f.pg))
	res, err := svc.GetExposureChains(context.Background(), f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, c := range res.Chains {
		out[c.TargetID] = true
	}
	return out
}

// assertLeftOut checks that only the finding `normal` speaks for the asset
// database, after `hide` took the other findings out of play.
func (f *pathDataFixture) assertLeftOut(t *testing.T, hide string) {
	t.Helper()
	ctx := context.Background()
	repo := NewFindingRepository(f.pg)
	hidden := []string{
		f.finding(t, "database", "dast", "critical", true),
		f.finding(t, "database", "pentest", "critical", true),
	}
	for _, id := range hidden {
		mustExec(t, f.db, hide, id)
	}

	counts, err := repo.KEVCriticalCountsByAsset(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if c := counts[f.ids["database"]]; c.KEV != 0 || c.Critical != 0 {
		t.Errorf("kev/critical counts = %+v, want none", c)
	}
	pentest, err := repo.PentestCountsByAsset(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if c := pentest[f.ids["database"]]; c.KEV != 0 || c.Critical != 0 {
		t.Errorf("pentest kev/critical counts = %+v, want none", c)
	}
	if f.targets(t)[f.ids["database"]] {
		t.Error("database is a chain target, want not")
	}

	normal := f.finding(t, "database", "dast", "medium", false)
	got, err := repo.AttackPathFindings(ctx, f.tenant, []string{f.ids["database"]})
	if err != nil {
		t.Fatal(err)
	}
	d := got[f.ids["database"]]
	if d.Lead == nil || d.Lead.ID != normal {
		t.Errorf("lead finding = %+v, want the medium one that counts", d.Lead)
	}
	if d.KEVCount != 2 {
		t.Errorf("kev count of the asset = %d, want 2: the finding counts are unchanged", d.KEVCount)
	}
}

func TestPathsIgnoreBranchOnly(t *testing.T) {
	newPathDataFixture(t).assertLeftOut(t, `UPDATE findings SET branch_only = true WHERE id = $1`)
}

func TestPathsIgnoreHeldFindings(t *testing.T) {
	newPathDataFixture(t).assertLeftOut(t, `UPDATE findings SET verification_state = 'held' WHERE id = $1`)
}

func TestPathsSkipArchivedAssets(t *testing.T) {
	for _, tc := range []struct {
		status string
		onPath bool
	}{{"active", true}, {"stale", true}, {"inactive", false}, {"archived", false}} {
		t.Run(tc.status, func(t *testing.T) {
			f := newPathDataFixture(t)
			f.finding(t, "database", "dast", "critical", true)
			mustExec(t, f.db, `UPDATE assets SET status = $2 WHERE id = $1`, f.ids["middle"], tc.status)

			nodes, err := NewAssetRepository(f.pg).ListAllNodes(context.Background(), f.tenant)
			if err != nil {
				t.Fatal(err)
			}
			listed := false
			for _, n := range nodes {
				listed = listed || n.ID == f.ids["middle"]
			}
			if listed != tc.onPath {
				t.Errorf("the middle is listed: %v, want %v", listed, tc.onPath)
			}
			if got := f.targets(t)[f.ids["database"]]; got != tc.onPath {
				t.Errorf("the database is reached: %v, want %v", got, tc.onPath)
			}
		})
	}
}
