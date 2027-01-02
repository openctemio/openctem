package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/component"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The upgrade advice of a package version answers for its open
// vulnerabilities one by one, and only for those the caller may see.
//
// DB-gated: needs DATABASE_URL pointing at a scratch database.
func TestListVersions_UpgradeAdvice(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewComponentRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	asset, asset2 := seedTestAsset(ctx, t, db, tenant), seedTestAsset(ctx, t, db, tenant)
	otherAsset := seedTestAsset(ctx, t, db, other)

	product, version := testdb.SeedPackageVersion(t, db, "", "pkg:maven/org.example/log-"+shared.NewID().String()+"@2.14.1")
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM software_products WHERE id = $1`, product)
	})
	link := func(tenant, asset shared.ID) {
		mustExec(t, db, `INSERT INTO asset_software (tenant_id, asset_id, product_id, software_version_id, source, confidence, relationship)
			VALUES ($1,$2,$3,$4,'package',100,'direct')`, tenant.String(), asset.String(), product, version)
	}
	link(tenant, asset)
	link(tenant, asset2)
	link(other, otherAsset)

	type finding struct {
		tenant, asset             shared.ID
		cve, status, ftype, fixed string
	}
	find := func(f finding) string {
		id := shared.NewID().String()
		if f.status == "" {
			f.status = "new"
		}
		if f.ftype == "" {
			f.ftype = "vulnerability"
		}
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, component_id, source, tool_name, message, title, severity,
				fingerprint, status, finding_type, cve_id, metadata)
			VALUES ($1,$2,$3,$4,'sca','trivy','m','t','high',$5,$6,$7,NULLIF($8,''),jsonb_build_object('fixed_versions', $9::jsonb))`,
			id, f.tenant.String(), f.asset.String(), version, "fp-"+id, f.status, f.ftype, f.cve, f.fixed)
		return id
	}
	advice := func(ctx context.Context, scope *shared.DataScope) *component.UpgradeAdvice {
		t.Helper()
		got, err := repo.ListVersions(ctx, tenant, shared.MustIDFromString(product), scope)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 {
			t.Fatalf("versions = %d, want 1", len(got))
		}
		return got[0].Upgrade
	}

	if got := advice(ctx, nil); got != nil {
		t.Fatalf("nothing is open, got advice %+v", got)
	}

	// The same vulnerability on two assets is one.
	find(finding{tenant: tenant, asset: asset, cve: "CVE-2030-0001", fixed: `["2.17.1"]`})
	find(finding{tenant: tenant, asset: asset2, cve: "CVE-2030-0001", fixed: `["2.17.1","2.12.2"]`})
	find(finding{tenant: tenant, asset: asset, cve: "CVE-2030-0002", fixed: `["3.0.0"]`})
	find(finding{tenant: tenant, asset: asset, cve: "CVE-2030-0003", fixed: `[]`})
	want := component.UpgradeAdvice{
		Version: "2.17.1", Open: 3, Fixes: 1, OtherVersion: 1, NoKnownFix: 1,
		CompleteVersion: "3.0.0", CompleteBreaking: true, CompleteFixes: 2,
	}
	if got := advice(ctx, nil); got == nil || *got != want {
		t.Fatalf("advice = %+v, want %+v", got, want)
	}

	// None of these may change it.
	for name, seed := range map[string]func(){
		"another organization's finding": func() {
			find(finding{tenant: other, asset: otherAsset, cve: "CVE-2030-0004", fixed: `["2.99.0"]`})
		},
		"a closed finding": func() {
			find(finding{tenant: tenant, asset: asset, cve: "CVE-2030-0005", status: "resolved", fixed: `["2.99.0"]`})
		},
		"a license finding": func() {
			find(finding{tenant: tenant, asset: asset, ftype: "license", fixed: `["2.99.0"]`})
		},
		"a held finding": func() {
			id := find(finding{tenant: tenant, asset: asset, cve: "CVE-2030-0006", fixed: `["2.99.0"]`})
			mustExec(t, db, `UPDATE findings SET verification_state = 'held' WHERE id = $1`, id)
		},
		"a finding on an out-of-scope asset": func() {
			out := seedTestAsset(ctx, t, db, tenant)
			link(tenant, out)
			find(finding{tenant: tenant, asset: out, cve: "CVE-2030-0008", fixed: `["2.99.0"]`})
			mustExec(t, db, `UPDATE findings SET asset_out_of_scope = true WHERE asset_id = $1`, out.String())
		},
	} {
		seed()
		if got := advice(ctx, nil); got == nil || *got != want {
			t.Errorf("%s changed the advice: %+v, want %+v", name, got, want)
		}
	}

	// A finding on an asset outside the caller's scope: asset2 only has the
	// first vulnerability.
	user := shared.NewID()
	mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'scoped')`, user.String(), "u-"+user.String()+"@example.com")
	mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1,$2,$3,'secondary')`,
		user.String(), tenant.String(), asset2.String())
	scoped := &shared.DataScope{TenantID: tenant, UserID: user}
	if got := advice(ctx, scoped); got == nil || got.Open != 1 || !got.Complete || got.Version != "2.17.1" || got.CompleteVersion != "" {
		t.Errorf("advice for one asset = %+v, want 1 open, all fixed by 2.17.1", got)
	}

	// A pentest finding counts for an administrator, not for somebody
	// outside its campaign.
	campaign := shared.NewID().String()
	mustExec(t, db, `INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1,$2,'advice')`, campaign, tenant.String())
	pentest := find(finding{tenant: tenant, asset: asset, cve: "CVE-2030-0007", fixed: `["2.99.0"]`})
	mustExec(t, db, `UPDATE findings SET source = 'pentest', pentest_campaign_id = $1 WHERE id = $2`, campaign, pentest)
	outside := shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: shared.NewID()})
	if got := advice(outside, nil); got == nil || *got != want {
		t.Errorf("advice for somebody outside the campaign = %+v, want %+v", got, want)
	}
	admin := shared.WithFindingViewer(ctx, shared.FindingViewer{Admin: true})
	if got := advice(admin, nil); got == nil || got.Open != 4 || got.Fixes != 2 || got.Version != "2.99.0" {
		t.Errorf("advice for an administrator = %+v, want 4 open, 2 fixed by 2.99.0", got)
	}
}
