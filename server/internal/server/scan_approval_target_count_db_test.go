package server

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	scandom "github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// An approval rule on the number of targets counts every asset of a scan,
// also when the scan names none: only asset groups, only a wildcard, or both.
func TestScanApprovalTargetCount_WithoutTypedNames_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		testdb.Skipf(t, "DATABASE_URL not set to a test database")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	tenant, group := shared.NewID(), shared.NewID()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tenant.String(), "count-"+tenant.String())
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant.String())
	})
	exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'g')`, group.String(), tenant.String())
	for i := range 5 {
		id := shared.NewID().String()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, $3, 'domain', 'active')`, id, tenant.String(), fmt.Sprintf("h%d.count.example.com", i))
		exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, group.String(), id)
	}

	svc := &scan.Service{}
	svc.SetApprovalGate(nil, postgres.NewScanApprovalRepository(&postgres.DB{DB: db}))
	rules := []scangov.Rule{{ID: "many", Name: "More than 3 targets", Enabled: true,
		Conditions: scangov.Conditions{TargetsOver: 3}, Requirement: scangov.Requirement{Approvals: 1}}}
	for name, c := range map[string]struct {
		targets []string
		group   bool
		count   int
	}{
		"a group":                          {group: true, count: 5},
		"a wildcard":                       {targets: []string{"*.count.example.com"}, count: 6},
		"a group and a wildcard":           {targets: []string{"*.count.example.com"}, group: true, count: 6},
		"a group and a name outside of it": {targets: []string{"typed.example.org"}, group: true, count: 6},
		"a group and a name in it":         {targets: []string{"h0.count.example.com"}, group: true, count: 5},
	} {
		sc := &scandom.Scan{TenantID: tenant, ScanType: scandom.ScanTypeSingle, ScannerName: "nuclei", ScheduleType: scandom.ScheduleManual, Targets: c.targets}
		if c.group {
			sc.AssetGroupIDs = []shared.ID{group}
		}
		_, facts, err := svc.GovernanceSubjectOf(ctx, sc)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if ev := scangov.Evaluate(scangov.ModeOn, rules, facts); facts.TargetCount != c.count || !ev.Required {
			t.Errorf("%s: %d targets, approval required %v, want %d and true", name, facts.TargetCount, ev.Required, c.count)
		}
	}
}

// An asset a scan reaches in more than one way (its rule, an asset group, a
// wildcard, a typed name) is one target.
func TestScanApprovalTargetCount_RuleAndOthersOnce_DB(t *testing.T) {
	h := newSelStack(t)
	ctx := context.Background()
	group := shared.NewID()
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'union')`, group.String(), h.tenantA.String())
	member := func(id shared.ID) {
		h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, group.String(), id.String())
	}
	member(h.asset(h.tenantA, "both.union.example.com", "env:union"))
	member(h.asset(h.tenantA, "group.union.example.com"))
	h.asset(h.tenantA, "rule.union.example.org", "env:union")
	h.asset(h.tenantA, "Mixed.union.example.com", "env:union", "team:mixed")
	h.asset(h.tenantB, "foreign.union.example.com", "env:union")

	saved, err := shared.IDFromString(h.create(h.owner, "union", tagRule("env:union")).ID)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		targets []string
		group   bool
		count   int
	}{
		"the rule":                       {count: 3},
		"and a group":                    {group: true, count: 4},
		"and a wildcard":                 {targets: []string{"*.union.example.com"}, count: 5},
		"and a name it matches":          {targets: []string{"both.union.example.com"}, count: 3},
		"and a name in other letters":    {targets: []string{"mixed.union.example.com"}, count: 3},
		"a group, a wildcard and a name": {targets: []string{"*.union.example.com", "both.union.example.com"}, group: true, count: 5},
	} {
		sc, _, _, err := h.services.Scan.GovernanceSubject(ctx, h.tenantA, saved)
		if err != nil {
			t.Fatal(err)
		}
		sc.Targets = c.targets
		if c.group {
			sc.AssetGroupIDs = []shared.ID{group}
		}
		_, facts, err := h.services.Scan.GovernanceSubjectOf(ctx, sc)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if facts.TargetCount != c.count {
			t.Errorf("%s: %d targets, want %d", name, facts.TargetCount, c.count)
		}
		if !slices.Contains(facts.AssetTags, "team:mixed") {
			t.Errorf("%s: the tags of a matched asset are not read: %v", name, facts.AssetTags)
		}
	}
}

// A stored name can have capitals (the path of a URL). The rules on tags,
// criticality and crown jewels read that asset when a scan names it.
func TestScanApprovalFacts_NameWithCapitals_DB(t *testing.T) {
	h := newSelStack(t)
	ctx := context.Background()
	stored := asset.NormalizeName("https://Portal.example.com/Admin", asset.AssetTypeApplication, "")
	if stored != "https://portal.example.com/Admin" {
		t.Fatalf("stored as %q", stored)
	}
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status, tags, is_crown_jewel)
		VALUES ($1, $2, $3, 'application', 'critical', 'active', ARRAY['env:portal'], true)`, shared.NewID().String(), h.tenantA.String(), stored)
	for _, target := range []string{stored, "https://Portal.example.com/Admin", "https://portal.example.com/admin"} {
		sc := &scandom.Scan{TenantID: h.tenantA, ScanType: scandom.ScanTypeSingle, ScannerName: "nuclei", ScheduleType: scandom.ScheduleManual, Targets: []string{target}}
		_, facts, err := h.services.Scan.GovernanceSubjectOf(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		if facts.TargetCount != 1 || !facts.CrownJewel || facts.MaxCriticality != "critical" || !slices.Contains(facts.AssetTags, "env:portal") {
			t.Errorf("%s: %d targets, crown jewel %v, criticality %q, tags %v; want 1, true, critical and env:portal",
				target, facts.TargetCount, facts.CrownJewel, facts.MaxCriticality, facts.AssetTags)
		}
	}
}

// The rules read the asset a direct target names and the one it is on, however
// the target is written, and the target stays one target.
func TestScanApprovalFacts_TargetForms_DB(t *testing.T) {
	h := newSelStack(t)
	ctx := context.Background()
	jewel := func(typ asset.AssetType, subType, name string) {
		t.Helper()
		stored := asset.NormalizeName(name, typ, subType)
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, sub_type, criticality, status, tags, is_crown_jewel)
			VALUES ($1, $2, $3::text, $4, NULLIF($5, ''), 'critical', 'active', ARRAY['on:' || $3::text], true)`, shared.NewID().String(), h.tenantA.String(), stored, string(typ), subType)
	}
	facts := func(sc *scandom.Scan) scangov.Facts {
		t.Helper()
		sc.TenantID, sc.ScanType, sc.ScannerName, sc.ScheduleType = h.tenantA, scandom.ScanTypeSingle, "nuclei", scandom.ScheduleManual
		_, f, err := h.services.Scan.GovernanceSubjectOf(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	jewel(asset.AssetTypeApplication, "", "https://site.forms.example/Portal")
	jewel(asset.AssetTypeDomain, "", "app.forms.example")
	jewel(asset.AssetTypeService, "open_port", "svc.forms.example:8443:tcp")
	jewel(asset.AssetTypeIPAddress, "", "2001:db8::1")
	jewel(asset.AssetTypeIPAddress, "", "203.0.113.7")
	jewel(asset.AssetTypeDomain, "", "bücher.forms.example")
	jewel(asset.AssetTypeDomain, "", "xn--mnchen-3ya.forms.example")
	for want, targets := range map[string][]string{
		"https://site.forms.example/Portal": {"https://site.forms.example/Portal/", "https://site.forms.example:443/portal", "https://user:pass@site.forms.example/Portal", "https://SITE.forms.example./Portal"},
		"app.forms.example": {"app.forms.example", "APP.Forms.example", "app.forms.example.", "app.forms.example:443", "app.forms.example:8080", "https://app.forms.example/", "https://app.forms.example:8443/a/b",
			"https://user@app.forms.example/a", "http://app.forms.example./"},
		"svc.forms.example:8443:tcp":   {"svc.forms.example:8443"},
		"2001:db8::1":                  {"2001:DB8:0::1", "[2001:db8::1]:443", "https://[2001:DB8:0::1]:8443/x"},
		"203.0.113.7":                  {"203.0.113.7:22", "203.0.113.7/32", "http://203.0.113.7/"},
		"bücher.forms.example":         {"bücher.forms.example", "xn--bcher-kva.forms.example", "https://xn--bcher-kva.forms.example/x"},
		"xn--mnchen-3ya.forms.example": {"münchen.forms.example", "https://MÜNCHEN.forms.example:443/", "*.xn--mnchen-3ya.forms.example", "*.münchen.forms.example"},
	} {
		for _, target := range targets {
			count := 1
			if strings.HasPrefix(target, "*.") {
				count = 2 // the wildcard and the asset it reaches
			}
			f := facts(&scandom.Scan{Targets: []string{target}})
			if f.TargetCount != count || !f.CrownJewel || f.MaxCriticality != "critical" || !slices.Equal(f.AssetTags, []string{"on:" + want}) {
				t.Errorf("%s: %d targets, crown jewel %v, criticality %q, tags %v; want %d and the facts of %s", target, f.TargetCount, f.CrownJewel, f.MaxCriticality, f.AssetTags, count, want)
			}
		}
	}
	for _, target := range []string{"app.forms.example.evil.test", "notapp.forms.example", "https://app.forms.example.evil.test/", "https://notapp.forms.example/", "https://app.forms.example@evil.test/", "https://evil.test/app.forms.example", "x.app.forms.example", "203.0.113.70", "[2001:db8::11]:443"} {
		if f := facts(&scandom.Scan{Targets: []string{target}}); f.TargetCount != 1 || f.CrownJewel || len(f.AssetTags) != 0 {
			t.Errorf("%s: %d targets, crown jewel %v, tags %v; want 1 and no facts", target, f.TargetCount, f.CrownJewel, f.AssetTags)
		}
	}

	// A group with the asset a target names is that one target; with only the
	// asset the target is on, it is a second one, as before.
	group := shared.NewID()
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'forms')`, group.String(), h.tenantA.String())
	h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) SELECT $1, id FROM assets WHERE tenant_id = $2 AND name = 'app.forms.example'`, group.String(), h.tenantA.String())
	for target, count := range map[string]int{"app.forms.example.": 1, "https://app.forms.example/a": 2} {
		if f := facts(&scandom.Scan{Targets: []string{target}, AssetGroupIDs: []shared.ID{group}}); f.TargetCount != count {
			t.Errorf("%s and its group: %d targets, want %d", target, f.TargetCount, count)
		}
	}
}

// A range of addresses gives the facts of the address assets inside it; what a
// range counts for stays the same.
func TestScanApprovalFacts_Ranges_DB(t *testing.T) {
	h := newSelStack(t)
	ctx := context.Background()
	for name, tenant := range map[string]shared.ID{"203.0.113.7": h.tenantA, "203.0.113.130": h.tenantA, "2001:db8:5::9": h.tenantA, "198.51.100.4": h.tenantB} {
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status, tags, is_crown_jewel)
			VALUES ($1, $2, $3::text, 'ip_address', 'critical', 'active', ARRAY['on:' || $3::text], true)`, shared.NewID().String(), tenant.String(), name)
	}
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status, tags)
		VALUES ($1, $2, '192.0.2.0/25', 'network', 'high', 'active', ARRAY['on:network'])`, shared.NewID().String(), h.tenantA.String())
	group := shared.NewID()
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'ranges')`, group.String(), h.tenantA.String())
	h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) SELECT $1, id FROM assets WHERE tenant_id = $2 AND name IN ('203.0.113.7', '192.0.2.0/25')`, group.String(), h.tenantA.String())
	for _, c := range []struct {
		targets []string
		group   bool
		count   int
		tags    []string
	}{
		{targets: []string{"203.0.113.0/24"}, tags: []string{"on:203.0.113.130", "on:203.0.113.7"}},
		{targets: []string{"203.0.113.99/24"}, tags: []string{"on:203.0.113.130", "on:203.0.113.7"}},
		{targets: []string{"203.0.113.0/29"}, tags: []string{"on:203.0.113.7"}},
		{targets: []string{"203.0.113.8/29"}},
		{targets: []string{"203.0.113.0/24", "203.0.113.0/25", "203.0.113.7"}, count: 1, tags: []string{"on:203.0.113.130", "on:203.0.113.7"}},
		{targets: []string{"203.0.113.1-203.0.113.7"}, count: 1, tags: []string{"on:203.0.113.7"}},
		{targets: []string{"203.0.113.8-203.0.113.129"}, count: 1},
		{targets: []string{"203.0.0.0/8"}, tags: []string{"on:203.0.113.130", "on:203.0.113.7"}},
		{targets: []string{"2001:db8:5::/64"}, tags: []string{"on:2001:db8:5::9"}},
		{targets: []string{"2001:DB8:5::/125"}},
		{targets: []string{"198.51.100.0/24"}},
		{targets: []string{"203.0.113.0/24"}, group: true, count: 2, tags: []string{"on:203.0.113.130", "on:203.0.113.7", "on:network"}},
		{targets: []string{"192.0.2.0/25"}, group: true, count: 2, tags: []string{"on:203.0.113.7", "on:network"}},
		{targets: []string{"192.0.2.0/25"}, tags: []string{"on:network"}},
	} {
		sc := &scandom.Scan{TenantID: h.tenantA, ScanType: scandom.ScanTypeSingle, ScannerName: "naabu", ScheduleType: scandom.ScheduleManual, Targets: c.targets}
		if c.group {
			sc.AssetGroupIDs = []shared.ID{group}
		}
		_, f, err := h.services.Scan.GovernanceSubjectOf(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(f.AssetTags)
		jewel := slices.ContainsFunc(c.tags, func(s string) bool { return s != "on:network" })
		if f.TargetCount != c.count || !slices.Equal(f.AssetTags, c.tags) || f.CrownJewel != jewel {
			t.Errorf("%q (group %v): %d targets, tags %q, crown jewel %v; want %d, %q, %v", c.targets, c.group, f.TargetCount, f.AssetTags, f.CrownJewel, c.count, c.tags, jewel)
		}
	}
}

// A host target reads the URLs stored on that host, and a URL target the
// service it is on.
func TestScanApprovalFacts_SitesAndServices_DB(t *testing.T) {
	h := newSelStack(t)
	add := func(typ, sub, name string) {
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, sub_type, criticality, status, tags, is_crown_jewel)
			VALUES ($1, $2, $3::text, $4, NULLIF($5, ''), 'critical', 'active', ARRAY['on:' || $3::text], true)`, shared.NewID().String(), h.tenantA.String(), name, typ, sub)
	}
	add("application", "", "https://web.sites.example/Portal")
	add("application", "", "https://port.sites.example:8443/x")
	add("application", "", "https://[2001:db8:7::1]:8443/x")
	add("service", "open_port", "svc.sites.example:8443:tcp")
	add("service", "open_port", "std.sites.example:443:tcp")
	for target, want := range map[string]string{
		"web.sites.example":              "https://web.sites.example/Portal",
		"WEB.sites.example.":             "https://web.sites.example/Portal",
		"port.sites.example":             "https://port.sites.example:8443/x",
		"2001:db8:7:0::1":                "https://[2001:db8:7::1]:8443/x",
		"https://svc.sites.example:8443": "svc.sites.example:8443:tcp",
		"https://std.sites.example/a":    "std.sites.example:443:tcp",
		"sites.example":                  "",
		"b.sites.example":                "",
		"https://svc.sites.example":      "",
		"http://std.sites.example/a":     "",
	} {
		_, f, err := h.services.Scan.GovernanceSubjectOf(context.Background(), &scandom.Scan{TenantID: h.tenantA, ScanType: scandom.ScanTypeSingle, ScannerName: "nuclei",
			ScheduleType: scandom.ScheduleManual, Targets: []string{target}})
		if err != nil {
			t.Fatal(err)
		}
		var tags []string
		if want != "" {
			tags = []string{"on:" + want}
		}
		if f.TargetCount != 1 || f.CrownJewel != (want != "") || !slices.Equal(f.AssetTags, tags) {
			t.Errorf("%s: %d targets, crown jewel %v, tags %q; want 1 and the facts of %q", target, f.TargetCount, f.CrownJewel, f.AssetTags, want)
		}
	}
}
