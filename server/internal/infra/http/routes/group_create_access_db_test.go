package routes

// A team is created with its access and members in one step (research/825 A1,
// A7, A9), against a migrated database.

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/group"
	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// newTeamHarness is the role binding harness with the access control
// repository wired, as in the server.
func newTeamHarness(t *testing.T) *grbHarness {
	t.Helper()
	h := newGRBHarness(t)
	db := &postgres.DB{DB: h.db}
	h.groups = accesscontrol.NewGroupService(postgres.NewGroupRepository(db), logger.NewNop(),
		accesscontrol.WithAccessControlRepository(postgres.NewAccessControlRepository(db)))
	h.groups.SetRoleBindings(postgres.NewGroupRoleBindingRepository(db), h.roleSvc)
	return h
}

// createTeam sends what POST /api/v1/groups decodes; extra is more JSON fields.
func (h *grbHarness) createTeam(actor shared.ID, slug, extra string) (string, error) {
	h.t.Helper()
	var in accesscontrol.CreateGroupInput
	body := `{"name":"` + slug + `","slug":"` + slug + `","group_type":"team"` + extra + `}`
	if err := json.Unmarshal([]byte(body), &in); err != nil {
		h.t.Fatal(err)
	}
	in.TenantID = h.tenant.String()
	g, err := h.groups.CreateGroup(context.Background(), in, actor, h.actx(actor))
	if err != nil {
		return "", err
	}
	return g.ID().String(), nil
}

func (h *grbHarness) count(q string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *grbHarness) teamsNamed(slug string) int {
	return h.count(`SELECT count(*) FROM groups WHERE tenant_id = $1 AND slug = $2`, h.tenant.String(), slug)
}

const (
	analystAccess = `,"access":{"presets":["security-analyst"],"scope_mode":"specific"}`
	allAssetsJSON = `,"access":{"presets":[],"scope_mode":"all_assets"}`
)

func TestCreateTeamWithAccess_AdminWhoIsNotOwner(t *testing.T) {
	h := newTeamHarness(t)
	id, err := h.createTeam(h.admin, "ct-admin", analystAccess)
	if err != nil {
		t.Fatalf("admin creates a team with access: %v", err)
	}
	if n := h.count(`SELECT count(*) FROM group_role_bindings WHERE group_id = $1`, id); n != 1 {
		t.Fatalf("team roles = %d, want 1", n)
	}
	// The creator is not put into a team that carries access.
	if n := h.count(`SELECT count(*) FROM group_members WHERE group_id = $1`, id); n != 0 {
		t.Fatalf("members = %d, want 0", n)
	}
}

func TestCreateTeamWithAccess_OwnerAndMembers(t *testing.T) {
	h := newTeamHarness(t)
	perm := analystPerm(t)
	id, err := h.createTeam(h.owner, "ct-owner", analystAccess+`,"members":[{"user_id":"`+h.member.String()+`","role":"member"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT count(*) FROM group_members WHERE group_id = $1`, id); n != 2 {
		t.Fatalf("members = %d, want the owner and the member", n)
	}
	found := false
	for _, p := range h.perms(h.member) {
		found = found || p == perm
	}
	if !found {
		t.Fatal("the member did not get the team's access")
	}
}

func TestCreateTeamWithAccess_OwnerOnlyRefusalIsAboutTheNewTeam(t *testing.T) {
	h := newTeamHarness(t)
	_, err := h.createTeam(h.admin, "ct-words", allAssetsJSON)
	if !errors.Is(err, accesscontrol.ErrNewTeamPrivilegedOwnerOnly) {
		t.Errorf("admin gives a new team all assets: %v", err)
	}
}

func TestCreateTeamWithAccess_RefusedWritesNothing(t *testing.T) {
	h := newTeamHarness(t)
	member := func(id shared.ID) string { return `,"members":[{"user_id":"` + id.String() + `","role":"member"}]` }

	// No recent confirmation.
	h.roleSvc.SetStepUpGate(denyGate{})
	if _, err := h.createTeam(h.owner, "ct-code", allAssetsJSON); !errors.Is(err, errStepUpNeeded) {
		t.Errorf("owner without a confirmation: %v", err)
	}
	h.roleSvc.SetStepUpGate(nil)

	cases := []struct {
		slug, extra string
		actor       shared.ID
		want        error
	}{
		// Only the owner makes a team privileged.
		{"ct-priv", allAssetsJSON, h.admin, shared.ErrForbidden},
		// Nobody raises their own access.
		{"ct-self", analystAccess + member(h.admin), h.admin, accesscontrol.ErrSelfJoinRoleTeam},
		// Members pass the check they would pass when added later.
		{"ct-above", analystAccess + member(h.member), h.lead, shared.ErrForbidden},
		{"ct-outside", allAssetsJSON + member(h.outsider), h.owner, accesscontrol.ErrExternalTeamFullData},
		{"ct-stranger", member(shared.NewID()), h.owner, shared.ErrNotFound},
	}
	for _, c := range cases {
		if _, err := h.createTeam(c.actor, c.slug, c.extra); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.slug, err, c.want)
		}
	}
	for _, slug := range []string{"ct-code", "ct-priv", "ct-self", "ct-above", "ct-outside", "ct-stranger"} {
		if n := h.teamsNamed(slug); n != 0 {
			t.Errorf("%s: a refused create left %d team(s)", slug, n)
		}
	}
	if n := h.count(`SELECT count(*) FROM roles WHERE tenant_id = $1 AND managed_group_id IS NOT NULL`, h.tenant.String()); n != 0 {
		t.Errorf("refused creates left %d managed role(s)", n)
	}
}

// Members given at creation ask for the confirmation that adding them to the
// security pool asks. The approval policy names the pool by id, so a new team
// cannot be it; the lookup here says it is, to prove the call is made.
func TestCreateTeamWithMembers_AsksWhatAddingThemAsks(t *testing.T) {
	h := newTeamHarness(t)
	h.groups.SetSecurityPoolGuard(func(context.Context, shared.ID, shared.ID) (bool, error) { return true, nil })
	h.groups.SetStepUpGate(denyGate{})
	_, err := h.createTeam(h.owner, "ct-pool", `,"members":[{"user_id":"`+h.member.String()+`","role":"member"}]`)
	if !errors.Is(err, errStepUpNeeded) {
		t.Errorf("members without a confirmation: %v", err)
	}
	if n := h.teamsNamed("ct-pool"); n != 0 {
		t.Errorf("a refused create left %d team(s)", n)
	}
}

// A write that fails after the team row (here the second role) leaves nothing.
func TestCreateTeamWithAccess_OneTransaction(t *testing.T) {
	h := newTeamHarness(t)
	g, err := group.NewGroup(h.tenant, "ct-tx", "ct-tx", group.GroupTypeTeam)
	if err != nil {
		t.Fatal(err)
	}
	newRole := func() *roledom.Role {
		r := roledom.New(rid(h.tenant), "ct-tx-role", "ct-tx-role", "", 0, false, []string{"findings:read"}, rid(h.owner))
		gid := rid(g.ID())
		r.SetManagedGroup(&gid)
		return r
	}
	repo := postgres.NewGroupRoleBindingRepository(&postgres.DB{DB: h.db})
	if err := repo.CreateGroupWithContents(context.Background(), g, nil, []*roledom.Role{newRole(), newRole()}, nil); err == nil {
		t.Fatal("two roles with one slug were written")
	}
	if n := h.teamsNamed("ct-tx"); n != 0 {
		t.Fatalf("a failed write left %d team(s)", n)
	}
}
