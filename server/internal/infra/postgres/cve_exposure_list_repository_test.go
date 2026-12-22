package postgres

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

func TestCVEListOrderBy(t *testing.T) {
	got, err := cveListOrderBy(vulnerability.CVEListSort{Key: vulnerability.CVEListSortRisk})
	if err != nil {
		t.Fatal(err)
	}
	want := "r.prio_rank ASC NULLS LAST, r.kev DESC NULLS LAST, (r.em_id IS NOT NULL) DESC NULLS LAST, " +
		"r.epss DESC NULLS LAST, r.cvss DESC NULLS LAST, r.assets DESC NULLS LAST, r.cve_id ASC"
	if got != want {
		t.Errorf("risk order\n got %s\nwant %s", got, want)
	}
	flipped, _ := cveListOrderBy(vulnerability.CVEListSort{Key: vulnerability.CVEListSortEPSS, Flipped: true})
	if flipped != "r.epss ASC NULLS LAST, r.cve_id ASC" {
		t.Errorf("flipped epss = %s", flipped)
	}
	cve, _ := cveListOrderBy(vulnerability.CVEListSort{Key: vulnerability.CVEListSortCVE, Flipped: true})
	if cve != "r.cve_id DESC" {
		t.Errorf("-cve = %s", cve)
	}
	if _, err := cveListOrderBy(vulnerability.CVEListSort{Key: "x; DROP TABLE findings"}); err == nil {
		t.Error("an unknown key must not reach SQL")
	}
	// Every key the domain accepts has SQL.
	for _, k := range []string{"risk", "cvss", "epss", "assets", "findings", "first_seen", "last_seen", "kev_due", "cve"} {
		if s, err := cveListOrderBy(vulnerability.CVEListSort{Key: k}); err != nil || !strings.HasSuffix(s, "r.cve_id ASC") {
			t.Errorf("key %s: %q %v", k, s, err)
		}
	}
}

// A page that needs the asset count of most CVEs reads the findings once; a
// page near the top reads its own CVEs again and keeps nothing.
func TestCVEListStatement_ReadsFindingsOnceWhenMostCVEsAreCounted(t *testing.T) {
	yes := true
	tenant, user := shared.NewID(), shared.NewID()
	actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: user, IsAdmin: true,
		Scope: &shared.DataScope{TenantID: tenant, UserID: user, Unrestricted: true}})
	if err != nil {
		t.Fatal(err)
	}
	where, err := filterspec.Compile(vulnerability.WithBranchOnlyDefault(&filterspec.Spec{}), vulnerability.FindingFields, actor)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		sort   string
		page   int
		hasFix *bool
		once   bool
	}{
		"first page":             {vulnerability.CVEListSortRisk, 1, nil, false},
		"last page read twice":   {vulnerability.CVEListSortRisk, 40, nil, false},
		"deep page":              {vulnerability.CVEListSortRisk, 41, nil, true},
		"by assets":              {vulnerability.CVEListSortAssets, 1, nil, true},
		"by assets, fix filter":  {vulnerability.CVEListSortAssets, 1, &yes, true},
		"deep page, no count":    {vulnerability.CVEListSortEPSS, 300, nil, false},
		"by assets, page 300":    {vulnerability.CVEListSortAssets, 300, nil, true},
		"first page, fix filter": {vulnerability.CVEListSortRisk, 1, &yes, false},
	} {
		query, _, _, err := cveListStatement(vulnerability.CVEListQuery{Where: where, TenantID: tenant, AssetScope: actor.AssetScopeSQL,
			Options: vulnerability.CVEListOptions{Sort: vulnerability.CVEListSort{Key: c.sort}, Page: c.page, PerPage: 25, HasFix: c.hasFix}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Contains(query, "once AS MATERIALIZED"); got != c.once {
			t.Errorf("%s: findings kept = %v, want %v", name, got, c.once)
		}
		// Ranking reads: the kept read alone, or the grouping and (with a
		// count) the CVEs near the page. The page's own two reads come on top.
		reads := strings.Count(query, "FROM findings WHERE (") - 2
		want := 1
		if !c.once && c.sort == vulnerability.CVEListSortRisk {
			want = 2
		}
		if reads != want {
			t.Errorf("%s: %d reads of the findings for the ranking, want %d", name, reads, want)
		}
	}
}

func TestAddCVEListProduct_Bounds(t *testing.T) {
	it := &vulnerability.CVEListItem{}
	addCVEListProduct(it, "openssl", "3.0.1", 4)
	addCVEListProduct(it, "openssl", "3.0.2", 1)
	addCVEListProduct(it, "zlib", "", 2)
	addCVEListProduct(it, "curl", "8.0", 1)
	addCVEListProduct(it, "expat", "2.5", 1)
	if len(it.Products) != vulnerability.MaxCVEListProducts {
		t.Fatalf("products = %d, want %d", len(it.Products), vulnerability.MaxCVEListProducts)
	}
	if p := it.Products[0]; p.Name != "openssl" || p.Findings != 5 || strings.Join(p.Versions, ",") != "3.0.1,3.0.2" {
		t.Errorf("openssl = %+v", p)
	}
	if p := it.Products[1]; p.Name != "zlib" || len(p.Versions) != 0 {
		t.Errorf("zlib = %+v (an empty version is not listed)", p)
	}
}
