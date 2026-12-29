package routes

// A team that carries a template which is no longer offered
// (docs/specs/role-templates.md), against a migrated database.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// carryRetired makes the team carry a template that is no longer offered, the
// way a team set up before that still does: it turns the managed role of an
// offered preset into the one of the old template.
func (h *grbHarness) carryRetired(id string) shared.ID {
	h.t.Helper()
	tpl, ok := permission.RoleTemplateByID(id)
	if !ok {
		h.t.Fatalf("no template %s", id)
	}
	if _, err := h.setAccess(h.owner, h.team, "specific", "external-tester"); err != nil {
		h.t.Fatal(err)
	}
	r := h.managedRoleOf(h.team, "external-tester")
	perms := permission.ToStrings(tpl.Permissions)
	h.exec(`UPDATE roles SET name = $2, template_id = $3, template_version = $4, template_permissions = $5 WHERE id = $1`,
		r.String(), tpl.Name, tpl.ID, tpl.Version, pq.Array(perms))
	h.exec(`DELETE FROM role_permissions WHERE role_id = $1`, r.String())
	h.exec(`INSERT INTO role_permissions (role_id, permission_id) SELECT $1::uuid, unnest($2::text[])`, r.String(), pq.Array(perms))
	return r
}

func (h *grbHarness) rolePerms(id shared.ID) []string {
	h.t.Helper()
	var out []string
	if err := h.db.QueryRowContext(context.Background(), `SELECT array_agg(permission_id ORDER BY permission_id) FROM role_permissions WHERE role_id = $1`, id.String()).Scan(pq.Array(&out)); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func presetIDs(v *accesscontrol.TeamAccessView) []string {
	out := make([]string, 0, len(v.Presets))
	for _, p := range v.Presets {
		out = append(out, p.TemplateID)
	}
	slices.Sort(out)
	return out
}

// A team keeps a template that is no longer offered: its access can still be
// saved, the role behind it is the same with the same permissions, and members
// keep what they had. For a team that does not carry it, it is refused by name
// and nothing is stored.
func TestTeamAccess_RetiredPresetStaysAndIsNotNew(t *testing.T) {
	h := newGRBHarness(t)
	ctx := context.Background()
	const retired = "bounty-triager"

	refused := func(what string, want []string, presets ...string) {
		t.Helper()
		_, err := h.setAccess(h.owner, h.team, "specific", presets...)
		if !errors.Is(err, accesscontrol.ErrTemplateNotOffered) || !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: %v, want not offered", what, err)
		} else if !strings.Contains(err.Error(), "Security analyst") {
			t.Errorf("%s: %q does not name the replacement", what, err)
		}
		v, err := h.groups.GetTeamAccess(ctx, h.tenant.String(), h.team.String())
		if err != nil {
			t.Fatal(err)
		}
		if got := presetIDs(v); !slices.Equal(got, want) {
			t.Errorf("%s: the team carries %v, want %v", what, got, want)
		}
	}
	refused("a team that never carried it", []string{}, "risk-approver", retired)
	if _, err := h.setAccess(h.owner, h.team, "specific"); err != nil {
		t.Fatal(err)
	}

	roleID := h.carryRetired(retired)
	perms := h.rolePerms(roleID)
	if err := h.addMember(h.owner, h.member); err != nil {
		t.Fatal(err)
	}
	memberHad := h.perms(h.member)

	v, err := h.groups.GetTeamAccess(ctx, h.tenant.String(), h.team.String())
	if err != nil || len(v.Presets) != 1 || v.Presets[0].Offered || v.Presets[0].ReplacedBy != "security-analyst" || v.Presets[0].UpdateAvailable {
		t.Errorf("view = %+v %v", v, err)
	}
	// The same access again, then one more preset beside it.
	for _, presets := range [][]string{{retired}, {retired, "risk-approver"}} {
		v, err := h.setAccess(h.owner, h.team, "specific", presets...)
		if err != nil {
			t.Fatalf("save %v: %v", presets, err)
		}
		if !slices.Equal(presetIDs(v), presets) {
			t.Fatalf("save %v: view %+v", presets, v)
		}
		if got := h.managedRoleOf(h.team, retired); got != roleID {
			t.Fatalf("save %v: the role was made again", presets)
		}
		if got := h.rolePerms(roleID); !slices.Equal(got, perms) {
			t.Fatalf("save %v: permissions changed: %v", presets, got)
		}
	}
	now := h.perms(h.member)
	for _, p := range memberHad {
		if !slices.Contains(now, p) {
			t.Errorf("the member lost %s", p)
		}
	}
	// Once a save without it is stored, it is new to the team again.
	if _, err := h.setAccess(h.owner, h.team, "specific", "risk-approver"); err != nil {
		t.Fatal(err)
	}
	refused("a team that gave it up", []string{"risk-approver"}, "risk-approver", retired)
	// A team of another organization is not found, whatever the preset.
	if _, err := h.setAccess(h.owner, h.otherTeam, "specific", retired); err == nil || errors.Is(err, accesscontrol.ErrTemplateNotOffered) {
		t.Errorf("another organization's team: %v", err)
	}
}

// Creating a team with its access starts something new, so a template that is
// no longer offered is refused there as it is for an existing team, for the
// owner too, and nothing is written.
func TestCreateTeamWithAccess_RetiredTemplateIsRefused(t *testing.T) {
	h := newTeamHarness(t)
	const both = `,"access":{"presets":["risk-approver","bounty-triager"],"scope_mode":"specific"}`
	for slug, actor := range map[string]shared.ID{"ct-retired-owner": h.owner, "ct-retired-admin": h.admin} {
		_, err := h.createTeam(actor, slug, both)
		if !errors.Is(err, accesscontrol.ErrTemplateNotOffered) {
			t.Errorf("%s: %v, want not offered", slug, err)
		} else if !strings.Contains(err.Error(), "Security analyst") {
			t.Errorf("%s: %q does not name the replacement", slug, err)
		}
		if n := h.teamsNamed(slug); n != 0 {
			t.Errorf("%s: a refused create left %d team(s)", slug, n)
		}
	}
	if n := h.count(`SELECT count(*) FROM roles WHERE tenant_id = $1 AND managed_group_id IS NOT NULL`, h.tenant.String()); n != 0 {
		t.Errorf("refused creates left %d managed role(s)", n)
	}
}
