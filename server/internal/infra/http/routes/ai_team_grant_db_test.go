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
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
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
	org := h.tenant()
	admin, member := h.member(org, "admin"), h.member(org, "member")
	blind, seeing := h.member(org, "viewer"), h.member(org, "viewer")
	h.customRoleMember(blind, org, permission.AIAccessManage)
	h.customRoleMember(seeing, org, permission.AIAccessManage, permission.MembersRead, permission.GroupsRead)
	h.mintToken(&blind, org)
	h.mintToken(&seeing, org)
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

	// Taking a group off that holds an administrator only takes away: allowed, and
	// the audit log names the group and who did it. Putting it back is not theirs.
	team := shared.NewID().String()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug, group_type) VALUES ($1::uuid, $2, 'Night shift', $1::text, 'team')`, team, org)
	h.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, team, admin.id)
	group := func(role string) string {
		return `{"role":"` + role + `","entries":[{"kind":"group","id":"` + team + `"}]}`
	}
	h.expect(admin, http.MethodPatch, settings, group("use"), http.StatusOK)
	h.expect(blind, http.MethodPatch, settings, group("none"), http.StatusOK)
	require.Equal(t, 1, h.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'role.unassigned'
		AND resource_type = 'group' AND resource_id = $2 AND resource_name = 'Night shift' AND actor_id = $3`, org, team, blind.id))
	h.expect(blind, http.MethodPatch, settings, group("use"), http.StatusForbidden)
	h.expect(admin, http.MethodPatch, settings, group("use"), http.StatusOK)
}

// Whoever manages the AI connections sees everybody's, and from which address one
// was used only of their own; an owner sees all addresses.
func TestAIConnections_AddressOfOthers_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		repo := postgres.NewMCPOAuthRepository(db)
		svc, err := mcpoauthapp.NewService(mcpoauthapp.Config{
			Repository: repo, Connections: repo, Endpoints: mcpoauth.Endpoints{}, Members: anyMember{},
			Permissions: noPermissions{}, FullData: postgres.NewDataScopeRepository(db), Reach: postgres.NewDataScopeRepository(db), Logger: logger.NewNop(),
		})
		require.NoError(t, err)
		hs.MCPConnections = handler.NewMCPConnectionsHandler(svc, logger.NewNop())
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org := h.tenant()
	owner, manager, member := h.member(org, "owner"), h.member(org, "viewer"), h.member(org, "member")
	h.customRoleMember(manager, org, permission.AIConnectionsManage)
	h.mintToken(&manager, org)
	client := shared.NewID().String()
	h.exec(`INSERT INTO mcp_oauth_clients (id, client_id, kind, tenant_id, name, redirect_uris)
		VALUES ($1::uuid, 'client-' || $1::text, 'organization', $2, 'Desk', ARRAY['http://127.0.0.1:33418/callback'])`, client, org)
	addresses := map[string]string{manager.id: "192.0.2.10", member.id: "192.0.2.20"}
	for who, ip := range addresses {
		h.exec(`INSERT INTO mcp_oauth_grants (tenant_id, user_id, client_ref, resource, scopes, last_used_at, last_used_ip, expires_at)
			VALUES ($1, $2, $3, 'r', ARRAY['mcp:findings.read'], now(), $4, now() + interval '1 day')`, org, who, client, ip)
	}
	// A connection is listed while it has a token to use.
	h.exec(`INSERT INTO mcp_oauth_tokens (token_hash, grant_id, kind, expires_at)
		SELECT 'test-' || id::text, id, 'refresh', now() + interval '1 day' FROM mcp_oauth_grants WHERE tenant_id = $1`, org)
	seen := func(u policyUser, path string) map[string]string {
		t.Helper()
		var list handler.MCPConnectionList
		require.NoError(t, json.Unmarshal([]byte(h.expect(u, http.MethodGet, path, "", http.StatusOK)), &list))
		out := map[string]string{}
		for _, c := range list.Data {
			require.NotNil(t, c.LastUsedAt)
			out[c.UserID] = c.LastUsedIP
		}
		return out
	}
	const all = "/api/v1/mcp-access/connections"
	require.Equal(t, addresses, seen(owner, all))
	require.Equal(t, map[string]string{manager.id: "192.0.2.10", member.id: ""}, seen(manager, all))
	require.Equal(t, map[string]string{member.id: "192.0.2.20"}, seen(member, "/api/v1/mcp-access/my-connections"))
	h.expect(member, http.MethodGet, all, "", http.StatusForbidden)
}
