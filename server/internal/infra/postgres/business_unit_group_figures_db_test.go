package postgres

// The figures of a business unit cover every asset the unit reaches: those
// added to it and those of the asset groups linked to it, each once. The
// unit's page, its stored counters, "never scanned" and the asset list and
// facet it opens all say the same number.

import (
	"context"
	"net/url"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/businessunit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

type unitFigures struct {
	assets, open, critical int
	risk                   float64
}

func TestBusinessUnitFigures_ThroughGroups_DB(t *testing.T) {
	ctx := context.Background()
	raw := openGroupsDB(t)
	db := &DB{DB: raw}
	repo := NewBusinessUnitRepository(db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%.80s: %v", q, err)
		}
	}
	tenant, other := seedTestTenant(ctx, t, raw), seedTestTenant(ctx, t, raw)
	unit := func(tid shared.ID) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tid.String(), "unit-"+id.String())
		return id
	}
	group := func(tid, bu shared.ID) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO asset_groups (id, tenant_id, name, business_unit_id) VALUES ($1, $2, $3, $4)`, id.String(), tid.String(), "group-"+id.String(), bu.String())
		return id
	}
	join := func(g, a shared.ID) {
		exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, g.String(), a.String())
	}
	host := func(tid shared.ID, risk int) shared.ID {
		id := seedOwnedAsset(ctx, t, raw, tid, nil)
		exec(`UPDATE assets SET risk_score = $2 WHERE id = $1`, id.String(), risk)
		return id
	}

	bu := unit(tenant)
	g1, g2 := group(tenant, bu), group(tenant, bu)
	a1, a2 := host(tenant, 80), host(tenant, 20)
	quiet := host(tenant, 50) // no finding and no scan
	join(g1, a1)
	join(g1, quiet)
	seedGroupFinding(ctx, t, raw, tenant, a1, "CVE-2099-6001", "critical", nil)
	seedGroupFinding(ctx, t, raw, tenant, a1, "CVE-2099-6002", "high", nil)
	seedGroupFinding(ctx, t, raw, tenant, a2, "CVE-2099-6003", "low", nil)

	// Another organization: its unit, its group and its asset never count
	// here, not even through a row that crosses the two.
	obu := unit(other)
	oa := host(other, 100)
	join(group(other, obu), oa)
	join(g1, oa)
	seedGroupFinding(ctx, t, raw, other, oa, "CVE-2099-6004", "critical", nil)

	live := func(scope *shared.DataScope) businessunit.Stats {
		t.Helper()
		m, err := repo.ScopedStats(ctx, tenant, []shared.ID{bu, obu}, scope)
		if err != nil {
			t.Fatal(err)
		}
		if m[obu] != (businessunit.Stats{}) {
			t.Errorf("a unit of another organization has figures: %+v", m[obu])
		}
		return m[bu]
	}
	stored := func() (f unitFigures) {
		t.Helper()
		if err := raw.QueryRowContext(ctx, `SELECT asset_count, finding_count, critical_finding_count, avg_risk_score FROM business_units WHERE id = $1`,
			bu.String()).Scan(&f.assets, &f.open, &f.critical, &f.risk); err != nil {
			t.Fatal(err)
		}
		return f
	}
	listed := func() int {
		t.Helper()
		spec, err := filterspec.ParseValues(url.Values{"business_unit": {bu.String()}}, assetlist.Fields, filterspec.Options{Unknown: filterspec.UnknownStrict})
		if err != nil {
			t.Fatal(err)
		}
		actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: shared.NewID(), IsAdmin: true})
		if err != nil {
			t.Fatal(err)
		}
		where, err := filterspec.Compile(spec, assetlist.Fields, actor)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM assets a WHERE a.deleted_at IS NULL AND `+where.SQL, where.Args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	same := func(name string, want unitFigures) {
		t.Helper()
		st := live(nil)
		if got := (unitFigures{st.AssetCount, st.FindingCount, st.CriticalFindingCount, st.AvgRiskScore}); got != want {
			t.Errorf("%s: the unit shows %+v, want %+v", name, got, want)
		}
		if err := repo.RecalculateCounts(ctx, tenant, bu); err != nil {
			t.Fatal(err)
		}
		if got := stored(); got != want {
			t.Errorf("%s: stored after a recalculation %+v, want %+v", name, got, want)
		}
		if n := listed(); n != want.assets {
			t.Errorf("%s: the asset list of the unit has %d, want %d", name, n, want.assets)
		}
		never, err := NewAssetLastScanRepository(db).NeverScannedInUnits(ctx, tenant, nil, []shared.ID{bu})
		if err != nil {
			t.Fatal(err)
		}
		wantNever := 0
		if want.assets > 0 { // the quiet one, in every state that has assets
			wantNever = 1
		}
		if never[bu] != wantNever {
			t.Errorf("%s: never scanned %d, want %d", name, never[bu], wantNever)
		}
		facets, err := NewAssetRepository(db).GetAggregateStats(ctx, tenant, asset.AccessScope{}, nil, nil, nil, "", nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if n := facets.ByBusinessUnit[bu.String()]; n != want.assets {
			t.Errorf("%s: the business unit facet has %d, want %d", name, n, want.assets)
		}
	}

	same("through a group only", unitFigures{2, 2, 1, 65})

	// The same asset added directly and in a second group counts once.
	if err := repo.AddAsset(ctx, tenant, bu, a1); err != nil {
		t.Fatal(err)
	}
	join(g2, a1)
	join(g2, a2)
	same("directly and through two groups", unitFigures{3, 3, 1, 50})

	// A limited reader counts only the assets they may see.
	reader := seedGroupsUser(ctx, t, raw, "example.com")
	for _, id := range []shared.ID{a2, quiet} {
		exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, reader.String(), tenant.String(), id.String())
	}
	scope := &shared.DataScope{TenantID: tenant, UserID: reader}
	if st := live(scope); st != (businessunit.Stats{AssetCount: 2, FindingCount: 1, AvgRiskScore: 35}) {
		t.Errorf("a limited reader sees %+v, want only their own two assets", st)
	}
	for _, ids := range [][]shared.ID{{bu}, nil} {
		if never, err := NewAssetLastScanRepository(db).NeverScannedInUnits(ctx, tenant, scope, ids); err != nil || never[bu] != 1 || never[obu] != 0 {
			t.Errorf("never scanned for a limited reader (units %v): %v %v, want 1", ids, never, err)
		}
	}
	if f, err := NewAssetRepository(db).GetAggregateStats(ctx, tenant, asset.AccessScope{DataScopeUserID: &reader}, nil, nil, nil, "", nil, ""); err != nil || f.ByBusinessUnit[bu.String()] != 2 {
		t.Errorf("the facet for a limited reader: %v %v, want 2", f.ByBusinessUnit, err)
	}
	// Someone limited only by private programs sees all three here.
	if st := live(&shared.DataScope{TenantID: tenant, UserID: reader, Unrestricted: true}); st.AssetCount != 3 {
		t.Errorf("a reader of everything but private programs counts %d assets, want 3", st.AssetCount)
	}

	// Taken away again, one way after the other.
	if err := repo.RemoveAsset(ctx, tenant, bu, a1); err != nil {
		t.Fatal(err)
	}
	same("no longer added directly", unitFigures{3, 3, 1, 50})
	exec(`DELETE FROM asset_group_members WHERE asset_id = $1 AND asset_group_id IN ($2, $3)`, a1.String(), g1.String(), g2.String())
	same("the asset left its groups", unitFigures{2, 1, 0, 35})
	exec(`UPDATE asset_groups SET business_unit_id = NULL WHERE id = $1`, g2.String())
	same("the group was unlinked", unitFigures{1, 0, 0, 50})
	exec(`UPDATE asset_groups SET business_unit_id = $2 WHERE id = $1`, g2.String(), bu.String())
	same("the group was linked again", unitFigures{2, 1, 0, 35})

	// A rescore keeps the stored counters, of an emptied unit too.
	queue := NewAssetRiskQueueRepository(db)
	seedGroupFinding(ctx, t, raw, tenant, a2, "CVE-2099-6005", "critical", nil)
	if err := queue.RefreshRollups(ctx, tenant, []shared.ID{a2}); err != nil {
		t.Fatal(err)
	}
	if got, want := stored(), (unitFigures{2, 2, 1, 35}); got != want {
		t.Errorf("stored after a rescore %+v, want %+v", got, want)
	}
	exec(`DELETE FROM asset_groups WHERE id IN ($1, $2)`, g1.String(), g2.String())
	if err := queue.RefreshRollups(ctx, tenant, []shared.ID{a2}); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != (unitFigures{}) {
		t.Errorf("stored of the emptied unit after a rescore %+v, want nothing", got)
	}
	same("its groups are gone", unitFigures{})

	// A deleted asset leaves the figures although its link stays.
	if err := repo.AddAsset(ctx, tenant, bu, a2); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE assets SET deleted_at = now() WHERE id = $1`, a2.String())
	same("its only asset was deleted", unitFigures{})
}
