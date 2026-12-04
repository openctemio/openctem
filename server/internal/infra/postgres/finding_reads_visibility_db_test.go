package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// visFixture is one organization with two assets and findings on them:
//
//	fIn       external finding on the restricted member's asset
//	fOut      external finding on an asset outside their scope
//	fAssigned external finding outside their scope, assigned to them
//	fPen      published pentest finding on their asset, in a campaign
//	fDraft    draft pentest finding on their asset, same campaign
//
// The restricted member is in no campaign; the tester and the client are
// members of it. All findings link to one reported CVE stub.
type visFixture struct {
	db                                 *sql.DB
	tenant, other                      shared.ID
	assetIn, assetOut                  shared.ID
	restricted, tester, client, admin  shared.ID
	fIn, fOut, fAssigned, fPen, fDraft shared.ID
	vuln                               shared.ID
	cve                                string
}

func newVisFixture(t *testing.T) *visFixture {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}
	f := &visFixture{db: db, tenant: seedTestTenant(ctx, t, db), other: seedTestTenant(ctx, t, db)}
	user := func() shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'vis')`, id.String(), id.String()+"@vis.test")
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id.String()) })
		return id
	}
	f.restricted, f.tester, f.client, f.admin = user(), user(), user(), user()
	f.assetIn, f.assetOut = seedAsset(ctx, t, db, f.tenant), seedAsset(ctx, t, db, f.tenant)
	exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		f.restricted.String(), f.tenant.String(), f.assetIn.String())
	camp := shared.NewID()
	exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'vis')`, camp.String(), f.tenant.String())
	exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester'), ($1, $2, $4, 'client')`,
		f.tenant.String(), camp.String(), f.tester.String(), f.client.String())
	f.fIn = seedFinding(ctx, t, db, f.tenant, f.assetIn, "external", "critical", "new")
	f.fOut = seedFinding(ctx, t, db, f.tenant, f.assetOut, "external", "critical", "new")
	f.fAssigned = seedFinding(ctx, t, db, f.tenant, f.assetOut, "external", "high", "new")
	f.fPen = seedFinding(ctx, t, db, f.tenant, f.assetIn, "pentest", "critical", "confirmed")
	f.fDraft = seedFinding(ctx, t, db, f.tenant, f.assetIn, "pentest", "critical", "draft")
	exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, f.fAssigned.String(), f.restricted.String())
	exec(`UPDATE findings SET pentest_campaign_id = $2 WHERE id = ANY($1::uuid[])`,
		"{"+f.fPen.String()+","+f.fDraft.String()+"}", camp.String())
	exec(`UPDATE findings SET title = 'title-' || id::text WHERE tenant_id = $1`, f.tenant.String())
	f.vuln = shared.NewID()
	f.cve = fmt.Sprintf("CVE-2099-%d", 10000+int(f.vuln.String()[30])*7+int(f.vuln.String()[31]))
	exec(`INSERT INTO vulnerabilities (id, cve_id, namespace, external_id, title, origin) VALUES ($1, $2, 'CVE', $2, 'stub', 'report')`,
		f.vuln.String(), f.cve)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM vulnerabilities WHERE id = $1`, f.vuln.String()) })
	exec(`UPDATE findings SET vulnerability_id = $2 WHERE tenant_id = $1`, f.tenant.String(), f.vuln.String())
	return f
}

func (f *visFixture) restrictedScope() *shared.DataScope {
	return &shared.DataScope{TenantID: f.tenant, UserID: f.restricted}
}

func visViewer(id shared.ID, admin bool) context.Context {
	return shared.WithFindingViewer(context.Background(), shared.FindingViewer{UserID: id, Admin: admin})
}

func visIDs(ids ...shared.ID) map[string]bool {
	m := map[string]bool{}
	for _, id := range ids {
		m[id.String()] = true
	}
	return m
}

func visSame(t *testing.T, what string, got []string, want map[string]bool) {
	t.Helper()
	seen := map[string]bool{}
	for _, g := range got {
		seen[g] = true
		if !want[g] {
			t.Errorf("%s: shows %s, which the caller may not see", what, g)
		}
	}
	for w := range want {
		if !seen[w] {
			t.Errorf("%s: misses %s", what, w)
		}
	}
}

// The IOC match lists name a matched finding only to a caller who may see
// it; another organization sees none of them.
func TestIOCMatches_FollowFindingVisibility_DB(t *testing.T) {
	f := newVisFixture(t)
	ctx := context.Background()
	ioc := shared.NewID()
	if _, err := f.db.ExecContext(ctx, `INSERT INTO iocs (id, tenant_id, ioc_type, value, value_normalized) VALUES ($1, $2, 'ip', '198.51.100.7', '198.51.100.7')`,
		ioc.String(), f.tenant.String()); err != nil {
		t.Fatal(err)
	}
	for _, fid := range []shared.ID{f.fIn, f.fOut, f.fAssigned, f.fPen, f.fDraft} {
		if _, err := f.db.ExecContext(ctx, `INSERT INTO ioc_matches (tenant_id, ioc_id, finding_id, reopened) VALUES ($1, $2, $3, true)`,
			f.tenant.String(), ioc.String(), fid.String()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.db.ExecContext(ctx, `INSERT INTO ioc_matches (tenant_id, ioc_id) VALUES ($1, $2)`, f.tenant.String(), ioc.String()); err != nil {
		t.Fatal(err)
	}
	repo := NewIOCRepository(&DB{DB: f.db})
	cases := []struct {
		name  string
		ctx   context.Context
		tid   shared.ID
		scope *shared.DataScope
		want  map[string]bool
		rows  int
	}{
		{"restricted member", visViewer(f.restricted, false), f.tenant, f.restrictedScope(), visIDs(f.fIn, f.fAssigned), 3},
		{"campaign tester", visViewer(f.tester, false), f.tenant, nil, visIDs(f.fIn, f.fOut, f.fAssigned, f.fPen, f.fDraft), 6},
		{"campaign client", visViewer(f.client, false), f.tenant, nil, visIDs(f.fIn, f.fOut, f.fAssigned, f.fPen), 5},
		{"administrator", visViewer(f.admin, true), f.tenant, nil, visIDs(f.fIn, f.fOut, f.fAssigned, f.fPen, f.fDraft), 6},
		{"restricted, no viewer recorded (fails closed)", ctx, f.tenant, f.restrictedScope(), visIDs(f.fIn, f.fAssigned), 3},
		{"another organization", visViewer(f.admin, true), f.other, nil, visIDs(), 0},
	}
	for _, c := range cases {
		for name, list := range map[string]func() ([]string, int){
			"by indicator": func() ([]string, int) {
				ms, err := repo.ListMatchesByIOC(c.ctx, c.tid, ioc, 50, 0, c.scope)
				if err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
				var ids []string
				for _, m := range ms {
					if m.FindingID != nil {
						ids = append(ids, m.FindingID.String())
					}
				}
				return ids, len(ms)
			},
			"tenant feed": func() ([]string, int) {
				ms, err := repo.ListMatchesByTenant(c.ctx, c.tid, 50, 0, c.scope)
				if err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
				var ids []string
				for _, m := range ms {
					if m.FindingID != nil {
						ids = append(ids, m.FindingID.String())
					}
				}
				return ids, len(ms)
			},
		} {
			ids, rows := list()
			visSame(t, c.name+" "+name, ids, c.want)
			if rows != c.rows {
				t.Errorf("%s %s: %d rows, want %d", c.name, name, rows, c.rows)
			}
		}
	}
}

// The risk explanation's top findings, the affected assets of a CVE, the
// catalog's reported-CVE stub, group findings and detections follow the
// findings list's rules.
func TestFindingJoinReads_FollowFindingVisibility_DB(t *testing.T) {
	f := newVisFixture(t)
	ctx := context.Background()

	// Top contributors of the restricted member's asset: no pentest finding.
	risk := NewAssetRiskQueueRepository(&DB{DB: f.db})
	top := func(c context.Context, scope *shared.DataScope) []string {
		cs, err := risk.TopContributors(c, f.tenant, f.assetIn, 10, scope)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, x := range cs {
			ids = append(ids, x.FindingID.String())
		}
		return ids
	}
	visSame(t, "risk contributors, restricted", top(visViewer(f.restricted, false), f.restrictedScope()), visIDs(f.fIn))
	visSame(t, "risk contributors, client", top(visViewer(f.client, false), nil), visIDs(f.fIn, f.fPen))
	visSame(t, "risk contributors, admin", top(visViewer(f.admin, true), nil), visIDs(f.fIn, f.fPen))
	visSame(t, "risk contributors, another organization", func() []string {
		cs, err := risk.TopContributors(visViewer(f.admin, true), f.other, f.assetIn, 10, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(cs) != 0 {
			return []string{"cross-tenant"}
		}
		return nil
	}(), visIDs())

	// Affected assets of the CVE: counts leave out pentest findings of
	// campaigns the caller is not in.
	findings := NewFindingRepository(&DB{DB: f.db})
	affected := func(c context.Context, tid shared.ID, scope *shared.DataScope) map[string]int {
		res, err := findings.ListAffectedAssetsByVulnerabilityID(c, tid, f.vuln, true, pagination.New(1, 50), scope)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, a := range res.Data {
			out[a.AssetID] = a.FindingCount
		}
		return out
	}
	if got := affected(visViewer(f.restricted, false), f.tenant, f.restrictedScope()); len(got) != 1 || got[f.assetIn.String()] != 1 {
		t.Errorf("affected assets, restricted member: %v, want only their asset with 1 finding", got)
	}
	if got := affected(visViewer(f.tester, false), f.tenant, nil); got[f.assetIn.String()] != 3 || got[f.assetOut.String()] != 2 {
		t.Errorf("affected assets, campaign tester: %v, want 3 and 2", got)
	}
	if got := affected(visViewer(f.client, false), f.tenant, nil); got[f.assetIn.String()] != 2 {
		t.Errorf("affected assets, campaign client: %v, want 2 on the in-scope asset (no draft)", got)
	}
	if got := affected(visViewer(f.admin, true), f.other, nil); len(got) != 0 {
		t.Errorf("affected assets, another organization: %v", got)
	}

	// The reported-CVE stub shows only through a finding the caller may see.
	vulns := NewVulnerabilityRepository(&DB{DB: f.db})
	stubShown := func(c context.Context, tid shared.ID, scope *shared.DataScope) bool {
		flt := vulnerability.NewVulnerabilityFilter()
		flt.CatalogView = true
		flt.ViewerTenantID = &tid
		flt.ViewerScope = scope
		flt.CVEIDs = []string{f.cve}
		res, err := vulns.List(c, flt, vulnerability.NewVulnerabilityListOptions(), pagination.New(1, 5))
		if err != nil {
			t.Fatal(err)
		}
		return len(res.Data) == 1
	}
	if !stubShown(visViewer(f.restricted, false), f.tenant, f.restrictedScope()) {
		t.Errorf("stub hidden from a member who sees a finding on it")
	}
	if stubShown(visViewer(f.admin, true), f.other, nil) {
		t.Errorf("stub shown to another organization")
	}
	if _, err := f.db.ExecContext(ctx, `UPDATE findings SET vulnerability_id = NULL WHERE id = ANY($1::uuid[])`,
		"{"+f.fIn.String()+","+f.fAssigned.String()+"}"); err != nil {
		t.Fatal(err)
	}
	if stubShown(visViewer(f.restricted, false), f.tenant, f.restrictedScope()) {
		t.Errorf("stub shown to a restricted member through findings outside their scope or campaign")
	}
	if !stubShown(visViewer(f.tester, false), f.tenant, nil) {
		t.Errorf("stub hidden from a member who sees a finding on it")
	}
}
