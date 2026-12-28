package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Searching the exclusions for an asset finds the entry that covers it, not
// only one that spells its name. Requires DATABASE_URL.
func TestScopeExclusionSearch_CoveringEntry(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeExclusionRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	x.exclusion(tenant, "domain", "*.search.example.org", "retired")
	x.exclusion(tenant, "domain", "app.search.example.org", "retired")
	x.exclusion(tenant, "domain", "unrelated.example.net", "retired")
	x.exclusion(tenant, "cidr", "192.0.2.0/24", "retired")
	mustExec(t, db, `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, path_prefix, reason, status, created_by, kind)
		VALUES ($1, 'path', '*.other.example.org/app', '/app', 'test', 'active', 'r', 'do_not_scan')`, tenant.String())
	x.exclusion(other, "domain", "*.example.org", "retired")

	for search, want := range map[string][]string{
		"app.search.example.org":            {"*.search.example.org", "app.search.example.org"},
		"https://app.search.example.org/in": {"*.search.example.org", "app.search.example.org"},
		"192.0.2.9":                         {"192.0.2.0/24"},
		"192.0.2.9:443":                     {"192.0.2.0/24"},
		"fe80::1%eth0":                      nil,
		"search.example":                    {"*.search.example.org", "app.search.example.org"},
		"x.other.example.org":               nil,
		"100%_nothing":                      nil,
	} {
		tid, s := tenant.String(), search
		res, err := repo.List(ctx, scope.ExclusionFilter{TenantID: &tid, Search: &s}, pagination.New(1, 50))
		if err != nil {
			t.Fatalf("%s: %v", search, err)
		}
		var got []string
		for _, e := range res.Data {
			got = append(got, e.Pattern())
		}
		slices.Sort(got)
		if !slices.Equal(got, want) || res.Total != int64(len(want)) {
			t.Errorf("%s: %v (total %d), want %v", search, got, res.Total, want)
		}
	}
}
