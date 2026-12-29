package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	aiaccessapp "github.com/openctemio/openctem/server/internal/app/aiaccess"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Whoever puts a person into a team on the list of who can use AI gives them AI:
// a team lead may not, somebody who may choose who can use AI may within their
// limits, and an invitation follows the same rule.
func TestTeamThatGivesAI_WhoMayAdd_DB(t *testing.T) {
	h := newGRBHarness(t)
	ctx := context.Background()
	list := postgres.NewAIAccessRepository(&postgres.DB{DB: h.db})
	h.groups.SetAIGivers(func(context.Context, shared.ID) ([]string, error) { return []string{"Hoa", "Minh"}, nil })
	manager := h.user(h.tenant, "internal", "")
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, manager.String(), h.tenant.String(),
		h.customRole(h.tenant, "ai-manager", false, "team:groups:read", "team:groups:write", "team:groups:members", "ai_access:manage").String())
	set := func(level aiaccess.Level, who ...aiaccess.Subject) {
		t.Helper()
		_, err := list.Set(ctx, h.tenant, nil, level, who)
		require.NoError(t, err)
	}
	inTeam := func(who shared.ID) (n int) {
		t.Helper()
		require.NoError(t, h.db.QueryRowContext(ctx, `SELECT count(*) FROM group_members WHERE group_id = $1 AND user_id = $2`, h.team.String(), who.String()).Scan(&n))
		return n
	}
	refused := func(why string, actor, who shared.ID) {
		t.Helper()
		err := h.addMember(actor, who)
		require.ErrorIs(t, err, accesscontrol.ErrTeamGivesAI, why)
		var ask *accesscontrol.TeamGivesAIError
		require.ErrorAs(t, err, &ask, why)
		require.Equal(t, []string{"Hoa", "Minh"}, ask.Ask, why)
		require.Zero(t, inTeam(who), why+": was added without AI")
	}

	set(aiaccess.Use, aiaccess.Group(h.team))
	refused("a team lead", h.lead, h.member)
	refused("a manager who is not on the list", manager, h.member)
	set(aiaccess.Use, aiaccess.Person(manager))
	refused("themselves", manager, manager)
	refused("an administrator", manager, h.admin)
	require.NoError(t, h.addMember(manager, h.member))
	require.Equal(t, 1, inTeam(h.member))

	invite := func(inviter shared.ID, creating bool) error {
		_, err := h.groups.CheckInvitationTeams(ctx, accesscontrol.InvitationTeamCheck{
			TenantID: h.tenant.String(), InviterID: inviter.String(), GroupIDs: []string{h.team.String()}, AtCreation: creating,
		})
		return err
	}
	for _, creating := range []bool{true, false} {
		require.ErrorIs(t, invite(h.lead, creating), accesscontrol.ErrTeamGivesAI, "an invitation by a team lead")
		require.NoError(t, invite(h.admin, creating))
	}
	require.NoError(t, invite(manager, false))
	// The inviter is no administrator any more when the invitation is accepted.
	inviter := h.user(h.tenant, "internal", roledom.AdminRoleID.String())
	require.NoError(t, invite(inviter, true))
	h.exec(`UPDATE user_roles SET role_id = $3 WHERE user_id = $1 AND tenant_id = $2`, inviter.String(), h.tenant.String(), roledom.MemberRoleID.String())
	require.ErrorIs(t, invite(inviter, false), accesscontrol.ErrTeamGivesAI, "a demoted inviter")
	set(aiaccess.Work, aiaccess.Group(h.team))
	require.ErrorIs(t, invite(manager, false), accesscontrol.ErrTeamGivesAI, "a team that gives more than they have")
	set(aiaccess.None, aiaccess.Group(h.team))
	require.NoError(t, invite(h.lead, false), "a team that is not on the list")
}

// A service account cannot be given a role that manages AI.
func TestServiceAccount_NeverManagesAI_DB(t *testing.T) {
	h := newGRBHarness(t)
	db := &postgres.DB{DB: h.db}
	roleSvc := accesscontrol.NewRoleService(h.roles, postgres.NewPermissionRepository(db), logger.NewNop())
	roleSvc.SetServiceAccountReader(postgres.NewServiceAccountRepository(db))
	sa := h.serviceAccount()
	give := func(perm permission.Permission) error {
		r := h.customRole(h.tenant, "sa-"+shared.NewID().String(), false, perm.String())
		return roleSvc.AssignRole(context.Background(), accesscontrol.AssignRoleInput{
			TenantID: h.tenant.String(), UserID: sa.String(), RoleID: r.String(),
		}, h.owner.String(), h.actx(h.owner))
	}
	for _, p := range []permission.Permission{permission.AISettingsRead, permission.AISettingsLimit, permission.AIAccessManage, permission.AIConnectionsManage} {
		require.ErrorIs(t, give(p), accesscontrol.ErrServiceAccountRoleCeiling, p)
	}
	require.NoError(t, give(permission.FindingsRead))
}

// Over HTTP: a manager works on the list without being able to read the members,
// and hears why an entry is refused only when they may see the people anyway.
func TestAIAccessManager_Routes_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		hs.AIAccess = handler.NewAIAccessHandler(aiaccessapp.NewService(postgres.NewAIAccessRepository(db),
			auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log), log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	saved := tenantPermissionChecker
	tenantPermissionChecker = roleRepoChecker{h: h}
	t.Cleanup(func() { tenantPermissionChecker = saved })
	org := h.tenant()
	admin, member := h.member(org, "admin"), h.member(org, "member")
	blind, seeing := h.member(org, "viewer"), h.member(org, "viewer")
	h.customRoleMember(blind, org, permission.AIAccessManage)
	h.customRoleMember(seeing, org, permission.AIAccessManage, permission.MembersRead, permission.GroupsRead)
	const settings, own = "/api/v1/organization/settings/ai/access", "/api/v1/me/ai-access"
	give := func(role string, who ...policyUser) string {
		req := handler.AIAccessChangeRequest{Role: role}
		for _, u := range who {
			req.Entries = append(req.Entries, handler.AIAccessSubject{Kind: "person", ID: u.id})
		}
		b, err := json.Marshal(req)
		require.NoError(t, err)
		return string(b)
	}
	require.Contains(t, h.expect(blind, http.MethodGet, settings, "", http.StatusOK), `"may":"none"`)
	require.Contains(t, h.expect(blind, http.MethodPatch, settings, give("use", member), http.StatusForbidden), "AI_ACCESS_LEVEL_TOO_HIGH")
	require.Contains(t, h.expect(blind, http.MethodGet, own, "", http.StatusOK), `"can_change":false`)
	h.expect(admin, http.MethodPatch, settings, give("use", blind, seeing), http.StatusOK)
	require.Contains(t, h.expect(blind, http.MethodGet, settings, "", http.StatusOK), `"may":"use"`)
	require.Contains(t, h.expect(blind, http.MethodGet, own, "", http.StatusOK), `"can_change":true`)
	h.expect(blind, http.MethodGet, settings+"/candidates", "", http.StatusOK)
	h.expect(blind, http.MethodPatch, settings, give("use", member), http.StatusOK)

	body := h.expect(blind, http.MethodPatch, settings, give("none", member, admin), http.StatusForbidden)
	require.Contains(t, body, "AI_ACCESS_NOT_ALLOWED")
	require.Contains(t, body, `"not_allowed":1`)
	require.NotContains(t, body, "administrator", "says that one of them is an administrator")
	require.Contains(t, h.expect(seeing, http.MethodPatch, settings, give("none", member, admin), http.StatusForbidden), `"administrator":1`)
	require.Contains(t, h.expect(member, http.MethodGet, own, "", http.StatusOK), `"role":"use"`, "nothing of a refused change is written")
}
