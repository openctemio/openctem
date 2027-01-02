package postgres

import (
	"net/url"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/businessunit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The figures of an asset row, the asset statistics, a group and a business
// unit come in two parts, the work and the informational findings, by the one
// definition. Held and compliance findings are in neither part.
func TestOpenRowParts_DB(t *testing.T) {
	f := newGroupFactsFixture(t)
	add := func(tenant, on shared.ID, severity, class, extra string) shared.ID {
		t.Helper()
		id := f.finding(tenant, on, "sast", "new")
		f.exec(`UPDATE findings SET severity = $2, priority_class = NULLIF($3, '') WHERE id = $1`, id.String(), severity, class)
		if extra != "" {
			f.exec(`UPDATE findings SET `+extra+` WHERE id = $1`, id.String())
		}
		return id
	}
	add(f.tenant, f.seen, "info", "P3", "")
	add(f.tenant, f.seen, "none", "P0", "") // exploited: work
	add(f.tenant, f.seen, "info", "P3", "practice = 'compliance'")
	add(f.tenant, f.seen, "info", "P3", "verification_state = 'held'")
	onlyHeld := f.asset(f.tenant, "only-held.example.com")
	add(f.tenant, onlyHeld, "high", "", "verification_state = 'held'")
	other := seedTestTenant(f.ctx, t, f.db)
	otherAsset := f.asset(other, "other-parts.example.com")
	add(other, otherAsset, "info", "P3", "")

	admin := f.as(f.member, true)
	assets := NewAssetRepository(&DB{DB: f.db})

	row, err := assets.GetByID(admin, f.tenant, f.seen)
	if err != nil {
		t.Fatal(err)
	}
	// 2 high, 1 campaign finding and the exploited one are work; the
	// compliance result stays in the row's total only.
	if c := row.FindingSeverityCounts(); row.FindingCount() != 6 || c.Work != 4 || c.Informational != 1 {
		t.Errorf("asset row: total %d, work %d, informational %d; want 6, 4, 1", row.FindingCount(), c.Work, c.Informational)
	}

	stats, err := assets.GetAggregateStats(admin, f.tenant, asset.AccessScope{}, nil, nil, nil, "", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if stats.FindingsTotal != 9 || stats.WorkCount != 7 || stats.InformationalCount != 1 {
		t.Errorf("asset stats: total %d, work %d, informational %d; want 9, 7, 1", stats.FindingsTotal, stats.WorkCount, stats.InformationalCount)
	}

	for _, has := range []bool{true, false} {
		res, err := assets.List(admin, asset.NewFilter().WithTenantID(f.tenant.String()).WithHasFindings(has),
			asset.NewListOptions(), pagination.New(1, 50))
		if err != nil {
			t.Fatal(err)
		}
		listed := false
		for _, a := range res.Data {
			listed = listed || a.ID() == onlyHeld
			if a.ID() == otherAsset {
				t.Errorf("has_findings=%v lists an asset of another organization", has)
			}
		}
		if listed == has {
			t.Errorf("has_findings=%v: an asset with only a held finding listed = %v, want %v", has, listed, !has)
		}
	}

	// The list's own filters (the query engine) agree with the row.
	actor := filterspec.SystemActor(f.tenant, "row parts test")
	for query, want := range map[string]bool{"has_findings=true": false, "has_findings=false": true, "finding_count=0": true} {
		values, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		spec, err := filterspec.ParseValues(values, assetlist.Fields, filterspec.Options{Unknown: filterspec.UnknownStrict})
		if err != nil {
			t.Fatal(err)
		}
		w, err := filterspec.Compile(spec, assetlist.Fields, actor)
		if err != nil {
			t.Fatal(err)
		}
		res, err := assets.ListWhere(admin, asset.WhereQuery{Where: w, PerPage: 100})
		if err != nil {
			t.Fatal(err)
		}
		listed := false
		for _, a := range res.Data {
			listed = listed || a.ID() == onlyHeld
		}
		if listed != want {
			t.Errorf("%s: an asset with only a held finding listed = %v, want %v", query, listed, want)
		}
	}

	units := NewBusinessUnitRepository(&DB{DB: f.db})
	bu := shared.NewID()
	f.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'parts')`, bu.String(), f.tenant.String())
	f.exec(`UPDATE asset_groups SET business_unit_id = $2 WHERE id = $1`, f.group.String(), bu.String())

	for _, path := range []string{"live", "facts"} {
		if path == "facts" {
			f.buildFacts()
		}
		g, err := f.repo.GetByTenantAndID(admin, f.tenant, f.group)
		if err != nil {
			t.Fatal(err)
		}
		if g.WorkCount() != 7 || g.InformationalCount() != 1 {
			t.Errorf("%s group: work %d, informational %d; want 7, 1", path, g.WorkCount(), g.InformationalCount())
		}
		gs, err := f.repo.GetStats(admin, f.tenant, nil)
		if err != nil {
			t.Fatal(err)
		}
		if gs.WorkCount != 7 || gs.InformationalCount != 1 {
			t.Errorf("%s group stats: work %d, informational %d; want 7, 1", path, gs.WorkCount, gs.InformationalCount)
		}
		counts, counted, err := units.ScopedFindingCounts(admin, f.tenant, []shared.ID{bu}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := counts[bu]; !counted || got != (businessunit.FindingCounts{Open: 8, Critical: 0, Informational: 1}) {
			t.Errorf("%s business unit: %+v (counted %v), want 8 open, 1 informational", path, got, counted)
		}
	}
}
