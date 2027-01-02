package routes

// The built-in roles a service account may be given on the Roles API, against
// a migrated database: Viewer and Remediator, nothing else, and only when the
// database says the account is a service account of the caller's organization.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type saRoles struct {
	*grbHarness
	repo *postgres.ServiceAccountRepository
}

func newSARoles(t *testing.T) *saRoles {
	h := newGRBHarness(t)
	repo := postgres.NewServiceAccountRepository(&postgres.DB{DB: h.db})
	h.roleSvc.SetServiceAccountReader(repo)
	return &saRoles{h, repo}
}

func (h *saRoles) give(actor, user shared.ID, role roledom.ID) error {
	return h.roleSvc.AssignRole(context.Background(), accesscontrol.AssignRoleInput{
		TenantID: h.tenant.String(), UserID: user.String(), RoleID: role.String()}, actor.String(), h.actx(actor))
}

func (h *saRoles) take(actor, user shared.ID, role roledom.ID) error {
	return h.roleSvc.RemoveRole(context.Background(), h.tenant.String(), user.String(), role.String(), h.actx(actor))
}

// held is the account's role rows, whatever the organization.
func (h *saRoles) held(user shared.ID) []string {
	h.t.Helper()
	rows, err := h.db.QueryContext(context.Background(), `SELECT role_id::text FROM user_roles WHERE user_id = $1 ORDER BY 1`, user.String())
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func TestServiceAccountBuiltInRoles_ViewerAndFixerOnly(t *testing.T) {
	h := newSARoles(t)
	sa := h.newServiceAccount(h.tenant, "bridge")
	for _, id := range []roledom.ID{roledom.ViewerRoleID, roledom.FixerRoleID} {
		if err := h.give(h.owner, sa, id); err != nil {
			t.Fatalf("give %s: %v", id, err)
		}
		if got := h.held(sa); !slices.Equal(got, []string{id.String()}) {
			t.Fatalf("after giving %s the account holds %v", id, got)
		}
		if !slices.Contains(h.perms(sa), "findings:read") {
			t.Errorf("%s gives no findings:read: %v", id, h.perms(sa))
		}
		if err := h.take(h.owner, sa, id); err != nil {
			t.Fatalf("take %s: %v", id, err)
		}
		// The membership label ("viewer") gives nothing by itself.
		if got := h.held(sa); len(got) != 0 || len(h.perms(sa)) != 0 {
			t.Errorf("after taking %s: roles %v, permissions %v", id, got, h.perms(sa))
		}
	}
	for _, id := range []roledom.ID{roledom.MemberRoleID, roledom.FixLeadRoleID, roledom.OwnerRoleID, roledom.AdminRoleID} {
		if err := h.give(h.owner, sa, id); !errors.Is(err, accesscontrol.ErrSystemRoleViaRoles) {
			t.Errorf("give %s: %v", id, err)
		}
		if err := h.take(h.owner, sa, id); !errors.Is(err, accesscontrol.ErrSystemRoleViaRoles) {
			t.Errorf("take %s: %v", id, err)
		}
	}
	if got := h.held(sa); len(got) != 0 {
		t.Errorf("a refused role was written: %v", got)
	}
}

// A person's built-in role is their membership's role: all six are refused
// here, given or taken, and nothing changes.
func TestServiceAccountBuiltInRoles_APersonIsRefusedAllSix(t *testing.T) {
	h := newSARoles(t)
	before := h.held(h.member)
	for _, role := range []roledom.ID{roledom.OwnerRoleID, roledom.AdminRoleID, roledom.MemberRoleID,
		roledom.FixLeadRoleID, roledom.FixerRoleID, roledom.ViewerRoleID} {
		if err := h.give(h.owner, h.member, role); !errors.Is(err, accesscontrol.ErrSystemRoleViaRoles) {
			t.Errorf("give %s to a person: %v", role, err)
		}
		if err := h.take(h.owner, h.member, role); !errors.Is(err, accesscontrol.ErrSystemRoleViaRoles) {
			t.Errorf("take %s from a person: %v", role, err)
		}
	}
	if got := h.held(h.member); !slices.Equal(got, before) {
		t.Errorf("the person's roles went from %v to %v", before, got)
	}
}

// The write itself decides what kind of account it is, in the transaction
// that stores the role: a caller that skipped every check still cannot give a
// built-in role to a person, to an AI agent or across organizations, nor any
// role but the two.
func TestServiceAccountBuiltInRoles_TheWriteChecksTheAccount(t *testing.T) {
	h := newSARoles(t)
	ctx := context.Background()
	sa := h.newServiceAccount(h.tenant, "bridge")
	foreign := h.newServiceAccount(h.other, "foreign bridge")
	aiAccount := h.newServiceAccount(h.tenant, "agent")
	h.exec(`INSERT INTO ai_agents (user_id, tenant_id, attest_due_at) VALUES ($1, $2, now() + interval '30 days')`, aiAccount.String(), h.tenant.String())
	viewer, member := shared.MustIDFromString(roledom.ViewerRoleID.String()), shared.MustIDFromString(roledom.MemberRoleID.String())

	h.exec(`DELETE FROM user_roles WHERE user_id = $1`, h.member.String())
	for name, c := range map[string]struct{ user, role shared.ID }{
		"a person":                          {h.member, viewer},
		"another organization's account":    {foreign, viewer},
		"an AI agent's account":             {aiAccount, viewer},
		"an unknown id":                     {shared.NewID(), viewer},
		"a role that is not one of the two": {sa, member},
	} {
		done, err := h.repo.GiveBuiltInRole(ctx, h.tenant, c.user, c.role, &h.owner)
		if err != nil || done {
			t.Errorf("give to %s: done %v, err %v", name, done, err)
		}
		if got := h.held(c.user); len(got) != 0 {
			t.Errorf("%s holds %v", name, got)
		}
	}
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, h.member.String(), h.tenant.String(), viewer.String())
	if account, _, err := h.repo.TakeBuiltInRole(ctx, h.tenant, h.member, viewer); err != nil || account {
		t.Errorf("take from a person: account %v, err %v", account, err)
	}
	if got := h.held(h.member); len(got) != 1 {
		t.Errorf("the person lost their role: %v", got)
	}
}

// Nobody gives, or takes away, more than they hold themselves.
func TestServiceAccountBuiltInRoles_NeedEveryRightOfTheRole(t *testing.T) {
	h := newSARoles(t)
	sa := h.newServiceAccount(h.tenant, "bridge")
	// The lead may assign roles and holds findings:read, not all of Viewer.
	if err := h.give(h.lead, sa, roledom.ViewerRoleID); !errors.Is(err, accesscontrol.ErrGrantForbidden) {
		t.Errorf("the lead gave Viewer: %v", err)
	}
	if got := h.held(sa); len(got) != 0 {
		t.Fatalf("written although refused: %v", got)
	}
	if err := h.give(h.owner, sa, roledom.ViewerRoleID); err != nil {
		t.Fatal(err)
	}
	if err := h.take(h.lead, sa, roledom.ViewerRoleID); !errors.Is(err, accesscontrol.ErrGrantForbidden) {
		t.Errorf("the lead took Viewer: %v", err)
	}
	// With every right of the role, the same person may.
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, h.lead.String(), h.tenant.String(), roledom.ViewerRoleID.String())
	if err := h.take(h.lead, sa, roledom.ViewerRoleID); err != nil {
		t.Errorf("a lead who holds Viewer: %v", err)
	}
	if err := h.give(h.lead, sa, roledom.ViewerRoleID); err != nil {
		t.Errorf("a lead who holds Viewer: %v", err)
	}
}

// Another organization's account answers exactly as an id that does not exist.
func TestServiceAccountBuiltInRoles_AnotherOrganizationLooksUnknown(t *testing.T) {
	h := newSARoles(t)
	foreign, unknown := h.newServiceAccount(h.other, "foreign bridge"), shared.NewID()
	for _, id := range []roledom.ID{roledom.ViewerRoleID, roledom.FixerRoleID} {
		for what, f := range map[string]func(shared.ID, shared.ID, roledom.ID) error{"give": h.give, "take": h.take} {
			a, b := f(h.owner, foreign, id), f(h.owner, unknown, id)
			if a == nil || b == nil || a.Error() != b.Error() {
				t.Errorf("%s %s: another organization's account %v, an unknown id %v", what, id, a, b)
			}
		}
	}
	if got := h.held(foreign); len(got) != 0 {
		t.Errorf("the foreign account holds %v", got)
	}
}

// Replacing the custom roles of a service account keeps the built-in one, as
// it keeps a person's.
func TestServiceAccountBuiltInRoles_StayWhenCustomRolesAreReplaced(t *testing.T) {
	h := newSARoles(t)
	sa := h.newServiceAccount(h.tenant, "bridge")
	if err := h.give(h.owner, sa, roledom.FixerRoleID); err != nil {
		t.Fatal(err)
	}
	if err := h.roleSvc.SetUserRoles(context.Background(), accesscontrol.SetUserRolesInput{
		TenantID: h.tenant.String(), UserID: sa.String(), RoleIDs: []string{h.analyst.String()}}, h.owner.String(), h.actx(h.owner)); err != nil {
		t.Fatal(err)
	}
	if got := h.held(sa); !slices.Contains(got, roledom.FixerRoleID.String()) || !slices.Contains(got, h.analyst.String()) || len(got) != 2 {
		t.Errorf("roles after the replace: %v", got)
	}
}
