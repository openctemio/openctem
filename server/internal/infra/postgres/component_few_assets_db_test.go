package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/component"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Naming the assets of a caller who sees few (fewScopeAssets) makes the reads
// of the components pages smaller and changes no answer: every read is compared
// with the one that checks every link of the organization.
//
// DB-gated: needs DATABASE_URL pointing at a scratch database.
func TestComponentPages_FewAssetsSameAnswer_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewComponentRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	product, version := map[string]string{}, map[string]string{}
	packages := []string{"seen", "shared", "unseen", "hidden", "foreign"}
	for _, name := range packages {
		product[name], version[name] = testdb.SeedPackageVersion(t, db, "", "pkg:npm/few-"+name+"-"+shared.NewID().String()+"@1.0.0")
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM software_products WHERE id = $1`, product[name]) })
	}
	campaign := shared.NewID().String()
	mustExec(t, db, `INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'few')`, campaign, tenant.String())
	find := func(org, asset shared.ID, pkg, kind, severity, rule string) string {
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, component_id, source, tool_name, message, title, severity, fingerprint, status, finding_type, rule_id)
			VALUES ($1, $2, $3, $4, 'sca', 'trivy', 'm', 't', $5, $6, 'new', $7, NULLIF($8, ''))`,
			id, org.String(), asset.String(), version[pkg], severity, "fp-"+id, kind, rule)
		return id
	}
	// asset makes an asset that uses the packages, each with an open
	// vulnerability, a license finding and one of a pentest campaign.
	asset := func(org shared.ID, uses ...string) shared.ID {
		a := seedTestAsset(ctx, t, db, org)
		for _, p := range uses {
			mustExec(t, db, `INSERT INTO asset_software (tenant_id, asset_id, product_id, software_version_id, source, confidence, relationship, licenses)
				VALUES ($1, $2, $3, $4, 'package', 100, 'direct', ARRAY['MIT'])`, org.String(), a.String(), product[p], version[p])
			find(org, a, p, "vulnerability", "high", "")
			find(org, a, p, "license", "medium", "GPL-3.0")
			if org == tenant {
				mustExec(t, db, `UPDATE findings SET source = 'pentest', pentest_campaign_id = $1 WHERE id = $2`,
					campaign, find(org, a, p, "vulnerability", "critical", ""))
			}
		}
		return a
	}
	first, second := asset(tenant, "seen", "shared"), asset(tenant, "shared")
	asset(tenant, "unseen", "shared")
	foreign := asset(other, "foreign", "shared")
	// The member has an access row for this asset, and it is hidden from them.
	hidden := asset(tenant, "hidden", "shared")
	program := shared.NewID().String()
	mustExec(t, db, `INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility) VALUES ($1, $2, 'p', repeat('a', 64), 'private')`, program, tenant.String())
	mustExec(t, db, `UPDATE assets SET program_only = TRUE WHERE id = $1`, hidden.String())
	mustExec(t, db, `INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`, tenant.String(), hidden.String(), program)

	person := func() shared.ID {
		id := shared.NewID()
		mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.com', 'few')`, id.String())
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id.String()) })
		return id
	}
	may := func(user, org shared.ID, assets ...shared.ID) {
		for _, a := range assets {
			mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
				user.String(), org.String(), a.String())
		}
	}
	member, nobody := person(), person()
	may(member, tenant, first, second, hidden)
	may(member, other, foreign)
	mine := &shared.DataScope{TenantID: tenant, UserID: member}
	all := &shared.DataScope{TenantID: tenant, UserID: member, Unrestricted: true}
	none := &shared.DataScope{TenantID: tenant, UserID: nobody}

	limit := fewAssets
	defer func() { fewAssets = limit }()
	yes := true
	filters := []component.Filter{
		{}, {Query: "few-shared"}, {AssetID: &first}, {AssetID: &hidden}, {Severities: []string{"critical"}}, {HasVulns: &yes},
	}
	// answers are every read of the pages; total is the packages with no filter.
	answers := func(t *testing.T, scope *shared.DataScope) (text string, total int64) {
		t.Helper()
		org, view := tenant, shared.FindingViewer{Admin: true}
		if scope != nil {
			org, view = scope.TenantID, shared.FindingViewer{UserID: scope.UserID}
		}
		vctx := shared.WithFindingViewer(ctx, view)
		var got []any
		for i, f := range filters {
			f.TenantID, f.Scope = org, scope
			list, err := repo.ListPackages(vctx, f, pagination.New(1, 50))
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				total = list.Total
			}
			facets, err := repo.PackageFacets(vctx, f)
			if err != nil {
				t.Fatal(err)
			}
			summary, err := repo.Summary(vctx, f)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, list, facets, summary)
		}
		for _, name := range packages {
			p, err := repo.GetPackage(vctx, org, shared.MustIDFromString(product[name]), scope)
			got = append(got, p, err != nil)
		}
		b, err := json.MarshalIndent(got, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		return string(b), total
	}
	for _, c := range []struct {
		name  string
		scope *shared.DataScope
		total int64
	}{
		{"member", mine, 2},
		{"member of no asset", none, 0},
		{"the same person in the other organization", &shared.DataScope{TenantID: other, UserID: member}, 2},
		{"unrestricted", all, 3},
		{"administrator", nil, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			fewAssets = -1 // no one has few assets: every link is checked
			checked, total := answers(t, c.scope)
			fewAssets = limit
			named, same := answers(t, c.scope)
			if total != c.total || same != c.total {
				t.Errorf("%d packages when every link is checked, %d when the assets are named, want %d", total, same, c.total)
			}
			a, b := strings.Split(checked, "\n"), strings.Split(named, "\n")
			for i := range min(len(a), len(b)) {
				if a[i] != b[i] {
					t.Fatalf("line %d: %q when every link is checked, %q when the assets are named", i, a[i], b[i])
				}
			}
			if len(a) != len(b) {
				t.Errorf("%d lines when every link is checked, %d when the assets are named", len(a), len(b))
			}
		})
	}

	for _, c := range []struct {
		name  string
		scope *shared.DataScope
		limit int
		named bool
		want  int
	}{
		{"administrator", nil, limit, false, 0},
		{"unrestricted", all, limit, false, 0},
		{"at the limit", mine, 3, true, 3},
		{"over the limit", mine, 2, false, 0},
		{"no asset", none, limit, true, 0},
	} {
		fewAssets = c.limit
		got, err := fewScopeAssets(ctx, db, c.scope)
		if err != nil || (got != nil) != c.named || len(got) != c.want {
			t.Errorf("%s: %v, %v, want %d assets, named %v", c.name, got, err, c.want, c.named)
		}
	}
}
