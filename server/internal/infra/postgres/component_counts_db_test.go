package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/component"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Every read of a package gives one caller the same number of open
// vulnerabilities (each once) and of open findings, and only of those the
// caller may see.
//
// DB-gated: needs DATABASE_URL pointing at a scratch database.
func TestComponentCounts_OneNumberEverywhere(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewComponentRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	a, b := seedTestAsset(ctx, t, db, tenant), seedTestAsset(ctx, t, db, tenant)
	gone, hidden := seedTestAsset(ctx, t, db, tenant), seedTestAsset(ctx, t, db, tenant)
	foreign := seedTestAsset(ctx, t, db, other)

	product, version := testdb.SeedPackageVersion(t, db, "", "pkg:npm/count-"+shared.NewID().String()+"@1.0.0")
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM software_products WHERE id = $1`, product)
	})
	productID := shared.MustIDFromString(product)
	links := map[shared.ID]string{}
	link := func(tenant, asset shared.ID) {
		id := shared.NewID().String()
		links[asset] = id
		mustExec(t, db, `INSERT INTO asset_software (id, tenant_id, asset_id, product_id, software_version_id, source, confidence, relationship)
			VALUES ($1,$2,$3,$4,$5,'package',100,'direct')`, id, tenant.String(), asset.String(), product, version)
	}
	link(tenant, a)
	link(tenant, b)
	link(tenant, gone)
	link(tenant, hidden)
	link(other, foreign)
	mustExec(t, db, `UPDATE asset_software SET superseded_at = now() WHERE id = $1`, links[gone])

	find := func(tenant, asset shared.ID, ftype, severity, status, cve, rule string) string {
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, component_id, source, tool_name, message, title, severity,
				fingerprint, status, finding_type, cve_id, rule_id)
			VALUES ($1,$2,$3,$4,'sca','trivy','m','t',$5,$6,$7,$8,NULLIF($9,''),NULLIF($10,''))`,
			id, tenant.String(), asset.String(), version, severity, "fp-"+id, status, ftype, cve, rule)
		return id
	}
	const vuln = "vulnerability"
	// Counted: one CVE on two assets, and one advisory with no CVE and no
	// catalog row.
	find(tenant, a, vuln, "high", "new", "CVE-2031-0001", "")
	find(tenant, b, vuln, "high", "confirmed", "CVE-2031-0001", "")
	find(tenant, a, vuln, "medium", "new", "", "GHSA-aaaa-bbbb-cccc")
	// Counted, in none of the four severities.
	find(tenant, b, vuln, "info", "new", "CVE-2031-0009", "")
	// Counted for the members of its campaign and for administrators.
	campaign := shared.NewID().String()
	mustExec(t, db, `INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1,$2,'counts')`, campaign, tenant.String())
	mustExec(t, db, `UPDATE findings SET source = 'pentest', pentest_campaign_id = $1 WHERE id = $2`,
		campaign, find(tenant, a, vuln, "critical", "new", "CVE-2031-0002", ""))
	// Not counted.
	find(tenant, a, "license", "high", "new", "", "GPL-3.0")
	find(tenant, a, vuln, "high", "resolved", "CVE-2031-0003", "")
	mustExec(t, db, `UPDATE findings SET verification_state = 'held' WHERE id = $1`, find(tenant, a, vuln, "high", "new", "CVE-2031-0004", ""))
	mustExec(t, db, `UPDATE findings SET branch_only = true WHERE id = $1`, find(tenant, a, vuln, "high", "new", "CVE-2031-0005", ""))
	mustExec(t, db, `UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, find(tenant, hidden, vuln, "high", "new", "CVE-2031-0006", ""))
	find(other, foreign, vuln, "high", "new", "CVE-2031-0007", "")
	// Open, on an asset that no longer has the package: shown apart.
	find(tenant, gone, vuln, "high", "new", "CVE-2031-0008", "")

	user := shared.NewID()
	mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'scoped')`, user.String(), "u-"+user.String()+"@example.com")
	mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1,$2,$3,'secondary')`,
		user.String(), tenant.String(), b.String())

	page := pagination.New(1, 100)
	total := func(c component.SeverityCounts) int { return c.Critical + c.High + c.Medium + c.Low }
	for _, c := range []struct {
		name                                            string
		viewer                                          shared.FindingViewer
		scope                                           *shared.DataScope
		findings, vulns, chips, notInUse, license, rows int
	}{
		{name: "an administrator", viewer: shared.FindingViewer{Admin: true}, findings: 5, vulns: 4, chips: 3, notInUse: 1, license: 1, rows: 5},
		{name: "somebody outside the campaign", viewer: shared.FindingViewer{UserID: shared.NewID()}, findings: 4, vulns: 3, chips: 2, notInUse: 1, license: 1, rows: 4},
		{
			name: "a person who sees one asset", viewer: shared.FindingViewer{UserID: user},
			scope: &shared.DataScope{TenantID: tenant, UserID: user}, findings: 2, vulns: 2, chips: 1, rows: 2,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := shared.WithFindingViewer(ctx, c.viewer)
			filter := component.Filter{TenantID: tenant, Scope: c.scope}
			got, once := map[string]int{}, map[string]int{} // findings; vulnerabilities, each once

			list, err := repo.ListPackages(ctx, filter, page)
			if err != nil || len(list.Data) != 1 {
				t.Fatalf("list = %d packages, %v", len(list.Data), err)
			}
			got["list"], once["list"] = list.Data[0].OpenFindings, list.Data[0].OpenVulnerabilities
			if n := total(list.Data[0].Vulnerabilities); n != c.chips {
				t.Errorf("severities add up to %d, want %d", n, c.chips)
			}
			if n := list.Data[0].LicenseViolations; n != c.license {
				t.Errorf("license violations = %d, want %d", n, c.license)
			}
			detail, err := repo.GetPackage(ctx, tenant, productID, c.scope)
			if err != nil {
				t.Fatal(err)
			}
			got["header"], once["header"] = detail.OpenFindings, detail.OpenVulnerabilities
			if detail.NotInUseFindings != c.notInUse {
				t.Errorf("header: not in use = %d, want %d", detail.NotInUseFindings, c.notInUse)
			}
			versions, err := repo.ListVersions(ctx, tenant, productID, c.scope)
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range versions {
				got["versions"] += v.OpenFindings
				once["versions"] += v.OpenVulnerabilities
				if v.Upgrade == nil || v.Upgrade.Open != c.vulns {
					t.Errorf("upgrade advice = %+v, want %d open", v.Upgrade, c.vulns)
				}
			}
			usages, err := repo.ListUsages(ctx, tenant, productID, component.UsageFilter{}, c.scope, page)
			if err != nil {
				t.Fatal(err)
			}
			for _, u := range usages.Data {
				got["where used"] += u.OpenFindings
			}
			tab, err := repo.ListVulnerabilities(ctx, tenant, productID, false, c.scope, page)
			if err != nil {
				t.Fatal(err)
			}
			notInUse := 0
			for _, v := range tab.Data {
				got["vulnerabilities"] += v.OpenFindingCount
				notInUse += v.NotInUseFindings
				if v.OpenFindingCount > 0 {
					once["vulnerabilities"]++
				}
				if v.CVEID == "" && v.AdvisoryID != "GHSA-AAAA-BBBB-CCCC" {
					t.Errorf("a vulnerability without a CVE has no id: %+v", v)
				}
			}
			if notInUse != c.notInUse || len(tab.Data) != c.rows || int(tab.Total) != c.rows {
				t.Errorf("tab: %d rows (total %d), not in use %d, want %d rows, %d", len(tab.Data), tab.Total, notInUse, c.rows, c.notInUse)
			}
			if len(got) != 5 || len(once) != 4 {
				t.Fatalf("read %d and %d places, want 5 and 4", len(got), len(once))
			}
			for place, n := range once {
				if n != c.vulns {
					t.Errorf("%s shows %d open vulnerabilities, want %d", place, n, c.vulns)
				}
			}
			for place, n := range got {
				if n != c.findings {
					t.Errorf("%s shows %d open findings, want %d", place, n, c.findings)
				}
			}

			sbom, err := repo.ListSBOMEntries(ctx, tenant, nil, c.scope, 100)
			if err != nil || len(sbom) != 1 || sbom[0].VulnerabilityCount != c.vulns {
				t.Errorf("SBOM export = %+v, %v, want one package with %d vulnerabilities", sbom, err, c.vulns)
			}
			sum, err := repo.Summary(ctx, filter)
			if err != nil || sum.VulnerablePackages != 1 || sum.LicenseViolations == nil || *sum.LicenseViolations != c.license {
				t.Errorf("summary = %+v, %v", sum, err)
			}
		})
	}

	// One asset: its package list, its graph and its export agree too.
	admin := shared.WithFindingViewer(ctx, shared.FindingViewer{Admin: true})
	onB, err := repo.ListAssetPackages(admin, tenant, b, page)
	if err != nil || len(onB.Data) != 1 || onB.Data[0].OpenFindings != 2 {
		t.Errorf("packages of one asset = %+v, %v, want 2 open", onB.Data, err)
	}
	nodes, err := repo.loadGraphNodes(admin, tenant, b, []string{links[b]})
	if err != nil || total(nodes[links[b]].Vulnerabilities) != 1 {
		t.Errorf("graph node = %+v, %v, want 1 open", nodes, err)
	}
	sbom, err := repo.ListSBOMEntries(admin, tenant, &b, nil, 100)
	if err != nil || len(sbom) != 1 || sbom[0].VulnerabilityCount != 2 {
		t.Errorf("SBOM of one asset = %+v, %v, want 2 vulnerabilities", sbom, err)
	}
	outside := shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: shared.NewID()})
	nodes, err = repo.loadGraphNodes(outside, tenant, a, []string{links[a]})
	if err != nil || total(nodes[links[a]].Vulnerabilities) != 2 {
		t.Errorf("graph node outside the campaign = %+v, %v, want 2 open", nodes, err)
	}
	// Closed findings come back only on request.
	all, err := repo.ListVulnerabilities(admin, tenant, productID, true, nil, page)
	if err != nil || len(all.Data) != 6 {
		t.Fatalf("with closed: %d rows, %v, want 6", len(all.Data), err)
	}
}
