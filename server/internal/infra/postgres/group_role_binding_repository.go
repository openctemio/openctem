package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/group"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// GroupRoleBindingRepository persists team role bindings
// (group_role_bindings). Every statement carries the tenant; the composite
// foreign keys refuse a group or role of another tenant and every built-in
// role (tenant_id NULL).
type GroupRoleBindingRepository struct {
	db *DB
}

// NewGroupRoleBindingRepository creates the repository.
func NewGroupRoleBindingRepository(db *DB) *GroupRoleBindingRepository {
	return &GroupRoleBindingRepository{db: db}
}

var _ group.RoleBindingRepository = (*GroupRoleBindingRepository)(nil)

func (r *GroupRoleBindingRepository) listBindings(ctx context.Context, where string, args ...any) ([]group.RoleBinding, error) {
	query := `
		SELECT b.tenant_id, b.group_id, g.name, b.role_id, ro.name, b.created_by, b.created_at
		FROM group_role_bindings b
		JOIN groups g ON g.id = b.group_id AND g.tenant_id = b.tenant_id
		JOIN roles ro ON ro.id = b.role_id AND ro.tenant_id = b.tenant_id
		WHERE ` + where + `
		ORDER BY g.name, ro.name, b.group_id, b.role_id
		LIMIT $3`
	rows, err := r.db.QueryContext(ctx, query, append(args, maxSubResourceRows)...)
	if err != nil {
		return nil, fmt.Errorf("list role bindings: %w", err)
	}
	defer rows.Close()
	var out []group.RoleBinding
	for rows.Next() {
		var tid, gid, rid string
		var b group.RoleBinding
		var createdBy sql.NullString
		var at time.Time
		if err := rows.Scan(&tid, &gid, &b.GroupName, &rid, &b.RoleName, &createdBy, &at); err != nil {
			return nil, fmt.Errorf("scan role binding: %w", err)
		}
		b.TenantID, _ = shared.IDFromString(tid)
		b.GroupID, _ = shared.IDFromString(gid)
		b.RoleID, _ = shared.IDFromString(rid)
		if createdBy.Valid {
			if id, err := shared.IDFromString(createdBy.String); err == nil {
				b.CreatedBy = &id
			}
		}
		b.CreatedAt = at
		out = append(out, b)
	}
	return out, rows.Err()
}

// ListGroupRoles returns the roles bound to a team, without the one that puts
// its members on the list of who can use AI (AIAccessRepository).
func (r *GroupRoleBindingRepository) ListGroupRoles(ctx context.Context, tenantID, groupID shared.ID) ([]group.RoleBinding, error) {
	return r.listBindings(ctx, "b.tenant_id = $1 AND b.group_id = $2 AND ro.ai_level IS NULL", tenantID.String(), groupID.String())
}

// GivesAI implements group.RoleBindingRepository.
func (r *GroupRoleBindingRepository) GivesAI(ctx context.Context, tenantID, groupID shared.ID) (bool, error) {
	var gives bool
	err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM group_role_bindings b
		               JOIN roles ro ON ro.id = b.role_id AND ro.tenant_id = b.tenant_id
		               WHERE b.tenant_id = $1 AND b.group_id = $2 AND ro.ai_level IS NOT NULL)`,
		tenantID.String(), groupID.String()).Scan(&gives)
	if err != nil {
		return false, fmt.Errorf("read whether the team gives AI: %w", err)
	}
	return gives, nil
}

// ListRoleGroups returns the teams a role is bound to.
func (r *GroupRoleBindingRepository) ListRoleGroups(ctx context.Context, tenantID, roleID shared.ID) ([]group.RoleBinding, error) {
	return r.listBindings(ctx, "b.tenant_id = $1 AND b.role_id = $2", tenantID.String(), roleID.String())
}

// BindRole binds a custom role of the tenant to a team of the tenant.
func (r *GroupRoleBindingRepository) BindRole(ctx context.Context, tenantID, groupID, roleID shared.ID, createdBy *shared.ID) error {
	var by sql.NullString
	if createdBy != nil {
		by = sql.NullString{String: createdBy.String(), Valid: true}
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO group_role_bindings (tenant_id, group_id, role_id, created_by) VALUES ($1, $2, $3, $4)`,
		tenantID.String(), groupID.String(), roleID.String(), by)
	switch {
	case err == nil:
		return nil
	case isUniqueViolation(err):
		return group.ErrRoleAlreadyBound
	case isForeignKeyViolation(err):
		// A built-in role, or a group or role of another tenant.
		return group.ErrSystemRoleBinding
	default:
		return fmt.Errorf("bind role: %w", err)
	}
}

// CreateGroupWithContents writes a new team, its managed roles with their
// bindings, and its first members in one transaction.
func (r *GroupRoleBindingRepository) CreateGroupWithContents(ctx context.Context, g *group.Group, members []*group.Member, roles []*role.Role, createdBy *shared.ID) error {
	var by sql.NullString
	if createdBy != nil {
		by = sql.NullString{String: createdBy.String(), Valid: true}
	}
	roleRepo := &RoleRepository{db: r.db}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := insertGroup(ctx, tx, g); err != nil {
			return err
		}
		for _, ro := range roles {
			if err := roleRepo.insertRole(ctx, tx, ro); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO group_role_bindings (tenant_id, group_id, role_id, created_by) VALUES ($1, $2, $3, $4)`,
				g.TenantID().String(), g.ID().String(), ro.ID().String(), by); err != nil {
				return fmt.Errorf("bind role: %w", err)
			}
		}
		for _, m := range members {
			if err := insertGroupMember(ctx, tx, m); err != nil {
				return err
			}
		}
		return nil
	})
}

// UnbindRole removes a binding.
func (r *GroupRoleBindingRepository) UnbindRole(ctx context.Context, tenantID, groupID, roleID shared.ID) error {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM group_role_bindings WHERE tenant_id = $1 AND group_id = $2 AND role_id = $3`,
		tenantID.String(), groupID.String(), roleID.String())
	if err != nil {
		return fmt.Errorf("unbind role: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("unbind role: %w", err)
	} else if n == 0 {
		return group.ErrRoleBindingMissing
	}
	return nil
}

// ListActiveMemberIDs returns the members of the team whose membership has
// not ended.
func (r *GroupRoleBindingRepository) ListActiveMemberIDs(ctx context.Context, tenantID, groupID shared.ID) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT gm.user_id
		FROM group_members gm
		JOIN groups g ON g.id = gm.group_id AND g.tenant_id = $1
		WHERE gm.group_id = $2 AND (gm.expires_at IS NULL OR gm.expires_at > now())`,
		tenantID.String(), groupID.String())
	if err != nil {
		return nil, fmt.Errorf("list team members: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("scan team member: %w", err)
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, fmt.Errorf("team member id: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListOutsideMembers returns up to limit members of the team who are external
// members of the organization (RFC-058) or service accounts: neither may hold
// full data access through a team.
func (r *GroupRoleBindingRepository) ListOutsideMembers(ctx context.Context, tenantID, groupID shared.ID, limit int) ([]group.OutsideMember, error) {
	if limit <= 0 || limit > group.MaxOutsideMembersListed {
		limit = group.MaxOutsideMembersListed
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT u.id, COALESCE(NULLIF(u.name, ''), u.email, ''), u.kind = 'service'
		FROM group_members gm
		JOIN groups g ON g.id = gm.group_id AND g.tenant_id = $1
		JOIN tenant_members tm ON tm.user_id = gm.user_id AND tm.tenant_id = $1
		JOIN users u ON u.id = gm.user_id
		WHERE gm.group_id = $2 AND (tm.kind = 'external' OR u.kind = 'service')
		ORDER BY 2, u.id
		LIMIT $3`,
		tenantID.String(), groupID.String(), limit)
	if err != nil {
		return nil, fmt.Errorf("list outside team members: %w", err)
	}
	defer rows.Close()
	var out []group.OutsideMember
	for rows.Next() {
		var id string
		var m group.OutsideMember
		if err := rows.Scan(&id, &m.Name, &m.Service); err != nil {
			return nil, fmt.Errorf("scan outside team member: %w", err)
		}
		if m.UserID, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("outside team member id: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// IsExternalMember reports whether the user is an external member of the
// organization or a service account (the full-data ceiling applies to both).
func (r *GroupRoleBindingRepository) IsExternalMember(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM tenant_members WHERE tenant_id = $1 AND user_id = $2 AND kind = 'external')
		     OR EXISTS (SELECT 1 FROM users WHERE id = $2 AND kind = 'service')`,
		tenantID.String(), userID.String()).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("check external member: %w", err)
	}
	return ok, nil
}

// ListUserTeamGrants returns the roles the user holds through the active
// teams they belong to (an ended membership counts as gone), without those that
// let them use AI (AIAccessRepository).
func (r *GroupRoleBindingRepository) ListUserTeamGrants(ctx context.Context, tenantID, userID shared.ID) ([]group.UserTeamGrant, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT g.id, g.name, ro.id, ro.name, ro.managed_group_id IS NOT NULL, COALESCE(ro.template_id, ''), gm.expires_at
		FROM v_user_role_grants v
		JOIN groups g ON g.id = v.group_id AND g.tenant_id = v.tenant_id
		JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = v.user_id
		JOIN roles ro ON ro.id = v.role_id AND ro.tenant_id = v.tenant_id
		WHERE v.tenant_id = $1 AND v.user_id = $2 AND v.source = 'group' AND ro.ai_level IS NULL
		ORDER BY g.name, ro.name
		LIMIT $3`, tenantID.String(), userID.String(), maxSubResourceRows)
	if err != nil {
		return nil, fmt.Errorf("list user team grants: %w", err)
	}
	defer rows.Close()
	var out []group.UserTeamGrant
	for rows.Next() {
		var gid, rid string
		var g group.UserTeamGrant
		var until sql.NullTime
		if err := rows.Scan(&gid, &g.GroupName, &rid, &g.RoleName, &g.Managed, &g.TemplateID, &until); err != nil {
			return nil, fmt.Errorf("scan user team grant: %w", err)
		}
		g.GroupID, _ = shared.IDFromString(gid)
		g.RoleID, _ = shared.IDFromString(rid)
		if until.Valid {
			t := until.Time
			g.MemberUntil = &t
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
