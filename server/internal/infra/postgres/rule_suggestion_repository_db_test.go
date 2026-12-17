package postgres

import (
	"errors"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Rule suggestions read one organization's data only: another tenant's
// tags, crown jewels, asset groups, licenses and teams never appear, and a
// restricted member's counts cover only the assets in their data scope.
// Requires DATABASE_URL.
func TestRuleSuggestionRepository_TenantAndScopeIsolation(t *testing.T) {
	db, ctx := openRegistryDB(t)
	repo := NewRuleSuggestionRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	user := seedGroupsUser(ctx, t, db, "rule-suggest.test")
	addTenantMember(ctx, t, db, tenant, user)

	asset := func(tid shared.ID, name string, tags []string, jewel bool, crit string) string {
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, tags, is_crown_jewel, criticality)
			VALUES ($1, $2, $3, 'domain', $4, $5, $6)`, id, tid.String(), name+"-"+id[:8], pq.Array(tags), jewel, crit)
		return id
	}
	a1 := asset(tenant, "a1", []string{"prod", "web"}, true, "critical")
	a2 := asset(tenant, "a2", []string{"prod"}, false, "low")
	asset(other, "b1", []string{"prod", "foreign-secret"}, true, "critical")
	foreign := asset(other, "b2", []string{"foreign-secret"}, false, "high")

	// Whole organization.
	tags, err := repo.TagCounts(ctx, tenant, nil, nil, 20)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, c := range tags {
		got[c.Value] = c.N
	}
	if got["prod"] != 2 || got["web"] != 1 || len(got) != 2 {
		t.Fatalf("own tags: %v", got)
	}
	if _, leaked := got["foreign-secret"]; leaked {
		t.Fatal("another tenant's tag appeared")
	}
	only, err := repo.TagCounts(ctx, tenant, nil, []string{"prod", "pci"}, 5)
	if err != nil || len(only) != 1 || only[0].Value != "prod" {
		t.Fatalf("only filter: %v %v", only, err)
	}
	if n, err := repo.CrownJewelCount(ctx, tenant, nil); err != nil || n != 1 {
		t.Fatalf("crown jewels: %d %v", n, err)
	}
	if n, err := repo.CriticalityCount(ctx, tenant, nil, []string{"high", "critical"}); err != nil || n != 1 {
		t.Fatalf("high criticality: %d %v", n, err)
	}

	// A restricted member sees only a2.
	mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1,$2,$3,'secondary')`,
		user.String(), tenant.String(), a2)
	scope := &shared.DataScope{TenantID: tenant, UserID: user}
	tags, err = repo.TagCounts(ctx, tenant, scope, nil, 20)
	if err != nil || len(tags) != 1 || tags[0].Value != "prod" || tags[0].N != 1 {
		t.Fatalf("scoped tags: %v %v", tags, err)
	}
	if n, err := repo.CrownJewelCount(ctx, tenant, scope); err != nil || n != 0 {
		t.Fatalf("scoped crown jewels: %d %v", n, err)
	}

	// Asset groups: counted over members, scoped, own tenant only.
	g := shared.NewID().String()
	fg := shared.NewID().String()
	mustExec(t, db, `INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'checkout')`, g, tenant.String())
	mustExec(t, db, `INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'foreign-group')`, fg, other.String())
	mustExec(t, db, `INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1,$2), ($1,$3), ($4,$5)`, g, a1, a2, fg, foreign)
	groups, err := repo.AssetGroupCounts(ctx, tenant, nil, 20)
	if err != nil || len(groups) != 1 || groups[0].Name != "checkout" || groups[0].N != 2 {
		t.Fatalf("asset groups: %v %v", groups, err)
	}
	groups, err = repo.AssetGroupCounts(ctx, tenant, scope, 20)
	if err != nil || len(groups) != 1 || groups[0].N != 1 {
		t.Fatalf("scoped asset groups: %v %v", groups, err)
	}

	// Licenses: single ids only, own tenant only, with the catalog category.
	link := func(tid shared.ID, assetID, purl string, lic ...string) {
		product, ver := testdb.SeedPackageVersion(t, db, tid.String(), purl)
		id := testdb.SeedPackageLink(t, db, tid.String(), assetID, product, ver, "package-lock.json", "direct")
		mustExec(t, db, `UPDATE asset_software SET licenses = $2 WHERE id = $1`, id, pq.Array(lic))
	}
	sfx := shared.NewID().String()[:8]
	link(tenant, a1, "pkg:npm/rs-a"+sfx+"@1.0.0", "GPL-3.0-only")
	link(tenant, a2, "pkg:npm/rs-b"+sfx+"@1.0.0", "MIT OR Apache-2.0")
	link(other, foreign, "pkg:npm/rs-c"+sfx+"@1.0.0", "Foreign-License-1")
	lics, err := repo.LicenseCounts(ctx, tenant, nil, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(lics) != 1 || lics[0].License != "GPL-3.0-only" || lics[0].N != 1 {
		t.Fatalf("licenses: %+v", lics)
	}
	if lics, err = repo.LicenseCounts(ctx, tenant, scope, 20); err != nil || len(lics) != 0 {
		t.Fatalf("scoped licenses (a2 declares only an expression): %+v %v", lics, err)
	}

	// Teams: another tenant's team is not found.
	team := shared.NewID()
	mustExec(t, db, `INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Payments', $3)`,
		team.String(), tenant.String(), "rs-"+team.String()[:8])
	if name, err := repo.GroupName(ctx, tenant, team); err != nil || name != "Payments" {
		t.Fatalf("own team: %q %v", name, err)
	}
	if _, err := repo.GroupName(ctx, other, team); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant's team: want not found, got %v", err)
	}
}
