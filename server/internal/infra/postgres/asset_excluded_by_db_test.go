package postgres

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// GET /assets?excluded_by= lists the assets the out-of-scope list counts for
// that exclusion: the tenant's own, inside the caller's data scope, and only
// while the exclusion is in effect. Another tenant's exclusion lists nothing.
// Requires DATABASE_URL.
func TestExcludedByFilter(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	x := scopeFlagFixture{t, db}
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	want := []string{
		x.asset(tenant, "a.shop.example.com", "subdomain", "active"),
		x.asset(tenant, "b.c.shop.example.com", "subdomain", "active"),
		x.asset(tenant, "shop.example.com", "domain", "active"),
	}
	slices.Sort(want)
	x.asset(tenant, "notshop.example.com", "subdomain", "active")
	x.asset(tenant, "198.51.100.4", "ip_address", "active")
	x.asset(other, "a.shop.example.com", "subdomain", "active")
	rule := x.exclusion(tenant, "domain", "*.shop.example.com", "not_ours")
	theirs := x.exclusion(other, "domain", "*.shop.example.com", "not_ours")
	repo := NewAssetRepository(&DB{DB: db})

	list := func(actor filterspec.Actor, id string) []string {
		t.Helper()
		spec, err := filterspec.ParseValues(url.Values{"excluded_by": {id}, "out_of_scope": {"include"}, "per_page": {"100"}},
			assetlist.Fields, filterspec.Options{Unknown: filterspec.UnknownStrict})
		if err != nil {
			t.Fatal(err)
		}
		w, err := filterspec.Compile(spec, assetlist.Fields, actor)
		if err != nil {
			t.Fatal(err)
		}
		res, err := repo.ListWhere(ctx, asset.WhereQuery{Where: w, PerPage: 100})
		if err != nil {
			t.Fatal(err)
		}
		return assetIDsSorted(res.Data)
	}
	all := filterspec.SystemActor(tenant, "excluded_by test")
	if got := list(all, rule); !slices.Equal(got, want) {
		t.Fatalf("got %s\nwant %s", strings.Join(got, ","), strings.Join(want, ","))
	}
	counts, err := NewScopeCoverageRepository(&DB{DB: db}).ExclusionAssetCounts(ctx, tenant, nil,
		[]scopeapp.BulkExclusionItem{{ExclusionType: "domain", Pattern: "*.shop.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if counts[0].Matched != len(want) {
		t.Errorf("the list counts %d assets, its link shows %d", counts[0].Matched, len(want))
	}
	if got := list(all, theirs); len(got) != 0 {
		t.Errorf("another tenant's exclusion lists %v", got)
	}

	user := shared.NewID()
	nobody, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: user,
		Scope: &shared.DataScope{TenantID: tenant, UserID: user}})
	if err != nil {
		t.Fatal(err)
	}
	if got := list(nobody, rule); len(got) != 0 {
		t.Errorf("outside the data scope: %v", got)
	}
	for _, change := range []string{"status = 'inactive'", "status = 'active', expires_at = now() - interval '1 day'", "expires_at = NULL, approved_at = NULL"} {
		mustExec(t, db, `UPDATE scope_exclusions SET `+change+` WHERE id = $1`, rule)
		if got := list(all, rule); len(got) != 0 {
			t.Errorf("%s: still lists %v", change, got)
		}
	}
}
