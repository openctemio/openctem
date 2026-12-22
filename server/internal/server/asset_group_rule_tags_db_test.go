package server

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/lib/pq"

	scandom "github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jwt"
)

// Over the real wiring: the tags read by the rule of an asset group that a
// scan or a team uses are changed only by people who may edit that rule, and
// an approval covers the rule as it was approved.

// memberToken adds a member of organization A whose custom role holds perms
// and sees every asset, and returns the member's token.
func (h *xoStack) memberToken(perms ...string) string {
	h.t.Helper()
	user, role := shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'member')`, user.String(), user.String()+"@xo.test")
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, user.String())
	})
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, user.String(), h.tenantA.String())
	// The membership may grant the built-in member role: only the custom role counts here.
	h.exec(`DELETE FROM user_roles WHERE user_id = $1`, user.String())
	h.exec(`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level, has_full_data_access) VALUES ($1, $2, $3, $3, 10, true)`,
		role.String(), h.tenantA.String(), "r-"+role.String())
	for _, p := range perms {
		h.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, role.String(), p)
	}
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, user.String(), h.tenantA.String(), role.String())
	tok, err := h.gen.GenerateTenantScopedAccessToken(user.String(), user.String()+"@xo.test", "member", h.seedSession(user),
		jwt.TenantMembership{TenantID: h.tenantA.String(), TenantSlug: h.slugA, Role: "member"}, false, 0, "password")
	if err != nil {
		h.t.Fatal(err)
	}
	return tok.AccessToken
}

func (h *xoStack) assetTags(id shared.ID) []string {
	h.t.Helper()
	var tags pq.StringArray
	if err := h.db.QueryRowContext(context.Background(), `SELECT COALESCE(tags, '{}') FROM assets WHERE id = $1`, id.String()).Scan(&tags); err != nil {
		h.t.Fatal(err)
	}
	return tags
}

func TestAssetGroupRuleTags_NeedTheRulePermission_DB(t *testing.T) {
	h := newXOStack(t)
	newAsset := func(tenant shared.ID) shared.ID {
		id := shared.NewID()
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, id.String(), tenant.String(), id.String()+".example.com")
		return id
	}
	newRuleGroup := func(tag string) shared.ID {
		id := shared.NewID()
		h.exec(`INSERT INTO asset_groups (id, tenant_id, name, rule) VALUES ($1, $2, $3, jsonb_build_object('v', 1, 'filter', jsonb_build_object('tags', jsonb_build_array($4::text))))`,
			id.String(), h.tenantA.String(), "g-"+id.String(), tag)
		return id
	}
	scanned, teamed := newRuleGroup("tier:scan"), newRuleGroup("tierteam:one")
	newRuleGroup("tierfree:one") // no scan or team uses it
	h.exec(`INSERT INTO scans (id, tenant_id, name, asset_group_ids, scan_type, scanner_name) VALUES ($1, $2, 'weekly', ARRAY[$3]::uuid[], 'single', 'nuclei')`,
		shared.NewID().String(), h.tenantA.String(), scanned.String())
	team := shared.NewID()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Team', $3)`, team.String(), h.tenantA.String(), "t-"+team.String())
	h.exec(`INSERT INTO group_asset_scope_rules (tenant_id, group_id, name, rule_type, match_asset_group_ids) VALUES ($1, $2, 'r', 'asset_group_match', ARRAY[$3]::uuid[])`,
		h.tenantA.String(), team.String(), teamed.String())

	editor := h.memberToken("assets:read", "assets:write")
	ruleEditor := h.memberToken("assets:read", "assets:write", "assets:groups:write")
	teamEditor := h.memberToken("assets:read", "assets:write", "assets:groups:write", "team:groups:write")

	for _, c := range []struct {
		name, token, tag string
		allowed          bool
	}{
		{"asset editor, group a scan uses", editor, "tier:scan", false},
		{"asset editor, another value of the same key", editor, "tier:other", false},
		{"asset editor, group a team uses", editor, "tierteam:one", false},
		{"asset editor, group nobody uses", editor, "tierfree:one", true},
		{"asset editor, a tag no rule reads", editor, "note:one", true},
		{"rule editor, group a scan uses", ruleEditor, "tier:scan", true},
		{"rule editor, group a team uses", ruleEditor, "tierteam:one", false},
		{"team editor, group a team uses", teamEditor, "tierteam:one", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			single, bulk := newAsset(h.tenantA), newAsset(h.tenantA)
			sc, body := h.call(c.token, http.MethodPut, "/api/v1/assets/"+single.String(), map[string]any{"tags_add": []string{c.tag}})
			bc, bbody := h.call(c.token, http.MethodPost, "/api/v1/assets/bulk/tags", map[string]any{"asset_ids": []string{bulk.String()}, "add": []string{c.tag}})
			want := http.StatusForbidden
			if c.allowed {
				want = http.StatusOK
			}
			if sc != want || bc != want {
				t.Fatalf("status = %d (%s), bulk %d (%s), want %d", sc, body, bc, bbody, want)
			}
			for _, id := range []shared.ID{single, bulk} {
				if got := slices.Contains(h.assetTags(id), c.tag); got != c.allowed {
					t.Fatalf("tag stored = %v, want %v", got, c.allowed)
				}
			}
		})
	}

	// Organization A's rules never govern organization B's tags.
	b := newAsset(h.tenantB)
	if code, body := h.call(h.tokenB, http.MethodPut, "/api/v1/assets/"+b.String(), map[string]any{"tags_add": []string{"tier:scan"}}); code != http.StatusOK {
		t.Fatalf("other organization: %d %s", code, body)
	}
}

func TestAssetGroupRuleChange_NeedsNewScanApproval_DB(t *testing.T) {
	h := newXOStack(t)
	group := shared.NewID()
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name, rule) VALUES ($1, $2, $3, '{"v":1,"filter":{"tags":["env:lab"]}}')`,
		group.String(), h.tenantA.String(), "g-"+group.String())
	sc := &scandom.Scan{TenantID: h.tenantA, ScanType: scandom.ScanTypeSingle, ScannerName: "nuclei",
		AssetGroupID: group, ScheduleType: scandom.ScheduleManual}
	digest := func() string {
		t.Helper()
		def, _, err := h.services.Scan.GovernanceSubjectOf(context.Background(), sc)
		if err != nil {
			t.Fatal(err)
		}
		return def.Digest()
	}
	approved := digest()
	if digest() != approved {
		t.Fatal("an unchanged rule changed the approved definition")
	}
	h.exec(`UPDATE asset_groups SET rule = '{"v":1,"filter":{"tags":["env:prod"]}}' WHERE id = $1`, group.String())
	if digest() == approved {
		t.Fatal("the group's rule changed and the approval still covers the scan")
	}
}
