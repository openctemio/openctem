package postgres

// Who holds a permission or a role in an organization, for decisions about
// people other than the caller (who may approve, verify, be told). A role
// counts the same whether it is assigned directly or bound to a team
// (v_user_role_grants), as it does for the caller's own permissions
// (RoleRepository.GetUserPermissions). Such a decision never reads user_roles
// itself (tests/unit/user_roles_reads_test.go).

// effectiveHolderSQL is the condition for "may act now and holds the
// permission": an active member with an active account, before the end of the
// membership, who is an owner or administrator or holds the permission through
// a role. The query joins tenant_members as m, users as u and left joins
// v_user_effective_role as ver; perm is the placeholder of the permission id.
func effectiveHolderSQL(perm string) string {
	return `m.status = 'active' AND u.status = 'active'
		  AND (m.expires_at IS NULL OR m.expires_at > now())
		  AND (ver.role IN ('owner', 'admin') OR EXISTS (
		        SELECT 1 FROM v_user_role_grants g
		        JOIN role_permissions rp ON rp.role_id = g.role_id
		        JOIN permissions p ON p.id = rp.permission_id AND p.is_active = TRUE
		        WHERE g.tenant_id = m.tenant_id AND g.user_id = m.user_id
		          AND rp.permission_id = ` + perm + `))`
}

// effectiveRoleIDsSQL is the array of the ids of every role the member m
// holds, each once.
const effectiveRoleIDsSQL = `ARRAY(SELECT DISTINCT g.role_id::text FROM v_user_role_grants g
		                      WHERE g.tenant_id = m.tenant_id AND g.user_id = m.user_id ORDER BY 1)`
