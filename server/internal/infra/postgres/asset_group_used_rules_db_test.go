package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The rules of asset groups that teams or scans use are listed (their tags
// become governed); a group nobody uses, an archived scan, an inactive scope
// rule and another tenant's group are not.
func TestListUsedRules_TeamsAndScans_DB(t *testing.T) {
	f := newRuleFixture(t)
	other := seedTestTenant(f.ctx, t, f.db)
	user := seedGroupsUser(f.ctx, t, f.db, "used-rules-"+shared.NewID().String()+".test")
	setRule := func(tid, gid shared.ID, tags ...string) {
		t.Helper()
		r := &assetgroup.Rule{Version: 1, Filter: assetgroup.RuleFilter{Tags: tags, ExcludeTags: []string{"decom:yes"}}}
		if err := f.repo.SetRule(f.ctx, tid, gid, r, &user, &user); err != nil {
			t.Fatal(err)
		}
	}
	scanned, teamed, unused, archived, inactive := f.group, f.newGroup(f.tenant, "team-"+shared.NewID().String()),
		f.newGroup(f.tenant, "unused-"+shared.NewID().String()), f.newGroup(f.tenant, "arch-"+shared.NewID().String()),
		f.newGroup(f.tenant, "inactive-"+shared.NewID().String())
	foreign := f.newGroup(other, "foreign-"+shared.NewID().String())
	for _, g := range []shared.ID{scanned, teamed, unused, archived, inactive} {
		setRule(f.tenant, g, "env:prod")
	}
	f.exec(`UPDATE asset_groups SET rule = '{"v":1,"filter":{"tags":["env:prod"]}}', rule_editor_id = NULL WHERE id = $1`, foreign.String())

	f.exec(`INSERT INTO scans (id, tenant_id, name, asset_group_ids, scan_type, scanner_name) VALUES ($1, $2, 'weekly', ARRAY[$3]::uuid[], 'single', 'nuclei')`,
		shared.NewID().String(), f.tenant.String(), scanned.String())
	f.exec(`INSERT INTO scans (id, tenant_id, name, asset_group_id, scan_type, scanner_name, archived_at) VALUES ($1, $2, 'old', $3, 'single', 'nuclei', NOW())`,
		shared.NewID().String(), f.tenant.String(), archived.String())
	team := shared.NewID()
	f.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Team', $3)`, team.String(), f.tenant.String(), "t-"+team.String())
	f.exec(`INSERT INTO group_asset_scope_rules (tenant_id, group_id, name, rule_type, match_asset_group_ids) VALUES ($1, $2, 'r', 'asset_group_match', ARRAY[$3]::uuid[])`,
		f.tenant.String(), team.String(), teamed.String())
	f.exec(`INSERT INTO group_asset_scope_rules (tenant_id, group_id, name, rule_type, match_asset_group_ids, is_active) VALUES ($1, $2, 'r2', 'asset_group_match', ARRAY[$3]::uuid[], false)`,
		f.tenant.String(), team.String(), inactive.String())
	// Another tenant's scan naming this tenant's unused group makes no use.
	f.exec(`INSERT INTO scans (id, tenant_id, name, asset_group_ids, scan_type, scanner_name) VALUES ($1, $2, 'x', ARRAY[$3]::uuid[], 'single', 'nuclei')`,
		shared.NewID().String(), other.String(), unused.String())

	used, err := f.repo.ListUsedRules(f.ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	got := map[shared.ID]assetgroup.UsedRule{}
	for _, u := range used {
		got[u.GroupID] = u
	}
	if len(got) != 2 {
		t.Fatalf("used rules = %+v, want the scanned and the team group only", used)
	}
	if u := got[scanned]; !u.ScanUse || u.TeamUse || len(u.Rule.TagsRead()) != 2 {
		t.Fatalf("scanned group: %+v", u)
	}
	if u := got[teamed]; !u.TeamUse || u.ScanUse {
		t.Fatalf("team group: %+v", u)
	}
	if o, err := f.repo.ListUsedRules(f.ctx, other); err != nil || len(o) != 0 {
		t.Fatalf("other tenant used rules: %+v %v", o, err)
	}
}

// An approval binds the digest of a group's rule and editor: it changes when
// the rule or the editor changes, groups without a rule have none, and
// another tenant's group is never read.
func TestGroupRuleDigests_DB(t *testing.T) {
	f := newRuleFixture(t)
	other := seedTestTenant(f.ctx, t, f.db)
	repo := NewScanApprovalRepository(&DB{DB: f.db})
	user := seedGroupsUser(f.ctx, t, f.db, "used-rules-"+shared.NewID().String()+".test")
	plain := f.newGroup(f.tenant, "plain-"+shared.NewID().String())
	foreign := f.newGroup(other, "foreign-"+shared.NewID().String())
	f.exec(`UPDATE asset_groups SET rule = '{"v":1,"filter":{"tags":["env:prod"]}}' WHERE id = $1`, foreign.String())

	set := func(tags ...string) {
		t.Helper()
		if err := f.repo.SetRule(f.ctx, f.tenant, f.group, &assetgroup.Rule{Version: 1, Filter: assetgroup.RuleFilter{Tags: tags}}, &user, &user); err != nil {
			t.Fatal(err)
		}
	}
	read := func(tid shared.ID, ids ...shared.ID) map[shared.ID]string {
		t.Helper()
		d, err := repo.GroupRuleDigests(f.ctx, tid, ids)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	set("env:prod")
	first := read(f.tenant, f.group, plain, foreign)
	if len(first) != 1 || first[f.group] == "" {
		t.Fatalf("digests = %v, want only the rule group", first)
	}
	set("env:prod")
	if again := read(f.tenant, f.group); again[f.group] != first[f.group] {
		t.Fatal("the same rule changed its digest")
	}
	set("env:prod", "env:staging")
	if widened := read(f.tenant, f.group); widened[f.group] == first[f.group] {
		t.Fatal("a widened rule kept its digest")
	}
	set("env:prod")
	f.exec(`UPDATE asset_groups SET rule_editor_id = NULL WHERE id = $1`, f.group.String())
	if ed := read(f.tenant, f.group); ed[f.group] == first[f.group] {
		t.Fatal("a new editor kept the digest")
	}
	if o := read(other, f.group); len(o) != 0 {
		t.Fatalf("another tenant read the rule digest: %v", o)
	}
}
