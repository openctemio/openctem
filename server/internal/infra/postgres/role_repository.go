package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
)

// RoleRepository implements role.Repository using PostgreSQL.
type RoleRepository struct {
	db *DB
}

// NewRoleRepository creates a new RoleRepository.
func NewRoleRepository(db *DB) *RoleRepository {
	return &RoleRepository{db: db}
}

// Create persists a new role.
func (r *RoleRepository) Create(ctx context.Context, ro *role.Role) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := r.insertRole(ctx, tx, ro); err != nil {
		return err
	}
	return tx.Commit()
}

// insertRole writes a role and its permissions inside tx.
func (r *RoleRepository) insertRole(ctx context.Context, tx *sql.Tx, ro *role.Role) error {
	// Insert role
	query := `
		INSERT INTO roles (id, tenant_id, slug, name, description, is_system,
		                   hierarchy_level, has_full_data_access, created_by, created_at, updated_at,
		                   template_id, template_version, template_permissions, managed_group_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`
	tplID, tplVersion, tplPerms := roleTemplateColumns(ro)
	var managedGroup sql.NullString
	if g := ro.ManagedGroupID(); g != nil {
		managedGroup = sql.NullString{String: g.String(), Valid: true}
	}

	var tenantID sql.NullString
	if ro.TenantID() != nil {
		tenantID = sql.NullString{String: ro.TenantID().String(), Valid: true}
	}

	var createdBy sql.NullString
	if ro.CreatedBy() != nil {
		createdBy = sql.NullString{String: ro.CreatedBy().String(), Valid: true}
	}

	_, err := tx.ExecContext(ctx, query,
		ro.ID().String(),
		tenantID,
		ro.Slug(),
		ro.Name(),
		ro.Description(),
		ro.IsSystem(),
		ro.HierarchyLevel(),
		ro.HasFullDataAccess(),
		createdBy,
		ro.CreatedAt(),
		ro.UpdatedAt(),
		tplID, tplVersion, tplPerms, managedGroup,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return role.ErrRoleSlugExists
		}
		return fmt.Errorf("failed to create role: %w", err)
	}

	// Insert role permissions using batch insert
	return r.insertPermissionsBatch(ctx, tx, ro.ID().String(), ro.Permissions())
}

// GetByID retrieves a role visible to tenantID: a system role (tenant_id IS
// NULL) or one of tenantID's custom roles.
func (r *RoleRepository) GetByID(ctx context.Context, tenantID, id role.ID) (*role.Role, error) {
	query := `
		SELECT id, tenant_id, slug, name, description, is_system,
		       hierarchy_level, has_full_data_access, created_at, updated_at, created_by,
		       template_id, template_version, template_permissions, managed_group_id, ai_level
		FROM roles
		WHERE id = $1 AND (tenant_id = $2 OR tenant_id IS NULL)
	`

	var (
		roleID            string
		dbTenantID        sql.NullString
		slug              string
		name              string
		description       sql.NullString
		isSystem          bool
		hierarchyLevel    int
		hasFullDataAccess bool
		createdAt         time.Time
		updatedAt         time.Time
		createdBy         sql.NullString
		tpl               roleTemplateRow
	)

	err := r.db.QueryRowContext(ctx, query, id.String(), tenantID.String()).Scan(
		&roleID, &dbTenantID, &slug, &name, &description,
		&isSystem, &hierarchyLevel, &hasFullDataAccess,
		&createdAt, &updatedAt, &createdBy,
		&tpl.id, &tpl.version, &tpl.permissions, &tpl.managed, &tpl.aiLevel,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, role.ErrRoleNotFound
		}
		return nil, fmt.Errorf("failed to get role: %w", err)
	}

	// Get permissions
	permissions, err := r.getPermissions(ctx, id)
	if err != nil {
		return nil, err
	}

	ro, err := r.reconstructRole(roleID, dbTenantID, slug, name, description,
		isSystem, hierarchyLevel, hasFullDataAccess,
		permissions, createdAt, updatedAt, createdBy)
	if err != nil {
		return nil, err
	}
	tpl.apply(ro)
	return ro, nil
}

// GetBySlug retrieves a role by slug.
func (r *RoleRepository) GetBySlug(ctx context.Context, tenantID *role.ID, slug string) (*role.Role, error) {
	var query string
	var args []any

	if tenantID == nil {
		// System role
		query = `
			SELECT id, tenant_id, slug, name, description, is_system,
			       hierarchy_level, has_full_data_access, created_at, updated_at, created_by
			FROM roles
			WHERE slug = $1 AND tenant_id IS NULL
		`
		args = []any{slug}
	} else {
		// Tenant role
		query = `
			SELECT id, tenant_id, slug, name, description, is_system,
			       hierarchy_level, has_full_data_access, created_at, updated_at, created_by
			FROM roles
			WHERE slug = $1 AND tenant_id = $2
		`
		args = []any{slug, tenantID.String()}
	}

	var (
		roleID            string
		dbTenantID        sql.NullString
		dbSlug            string
		name              string
		description       sql.NullString
		isSystem          bool
		hierarchyLevel    int
		hasFullDataAccess bool
		createdAt         time.Time
		updatedAt         time.Time
		createdBy         sql.NullString
	)

	err := r.db.QueryRowContext(ctx, query, args...).Scan(
		&roleID, &dbTenantID, &dbSlug, &name, &description,
		&isSystem, &hierarchyLevel, &hasFullDataAccess,
		&createdAt, &updatedAt, &createdBy,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, role.ErrRoleNotFound
		}
		return nil, fmt.Errorf("failed to get role: %w", err)
	}

	id, _ := role.ParseID(roleID)
	permissions, err := r.getPermissions(ctx, id)
	if err != nil {
		return nil, err
	}

	return r.reconstructRole(roleID, dbTenantID, dbSlug, name, description,
		isSystem, hierarchyLevel, hasFullDataAccess,
		permissions, createdAt, updatedAt, createdBy)
}

// ListForTenant returns all roles available for a tenant, except the roles
// teams manage for themselves (managed roles are shown on the team) and those
// behind the list of who can use AI (AIAccessRepository).
// OPTIMIZED: Uses batch permission loading to avoid N+1 queries.
func (r *RoleRepository) ListForTenant(ctx context.Context, tenantID role.ID) ([]*role.Role, error) {
	return r.queryRoles(ctx, `
		WHERE (tenant_id IS NULL OR tenant_id = $1)
		  AND managed_group_id IS NULL AND ai_level IS NULL
		ORDER BY hierarchy_level DESC, name ASC
	`, tenantID.String())
}

// ListByIDs returns the given roles that are visible to the tenant (its own
// and the built-in ones), managed roles included, with their permissions in
// one batch. Ids of another tenant's roles are not returned.
func (r *RoleRepository) ListByIDs(ctx context.Context, tenantID role.ID, ids []role.ID) ([]*role.Role, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = id.String()
	}
	return r.queryRoles(ctx, `
		WHERE (tenant_id IS NULL OR tenant_id = $1) AND id = ANY($2::uuid[])
		ORDER BY hierarchy_level DESC, name ASC
	`, tenantID.String(), pq.Array(strs))
}

// ListTeamRoles returns, for each of the given teams of the tenant, the roles
// bound to it (managed presets and hand-bound roles), in three queries
// whatever the number of teams.
func (r *RoleRepository) ListTeamRoles(ctx context.Context, tenantID role.ID, groupIDs []role.ID) (map[role.ID][]*role.Role, error) {
	out := make(map[role.ID][]*role.Role)
	if len(groupIDs) == 0 {
		return out, nil
	}
	gs := make([]string, len(groupIDs))
	for i, id := range groupIDs {
		gs[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT group_id, role_id FROM group_role_bindings
		  WHERE tenant_id = $1 AND group_id = ANY($2::uuid[])`, tenantID.String(), pq.Array(gs))
	if err != nil {
		return nil, fmt.Errorf("failed to list team role bindings: %w", err)
	}
	defer rows.Close()
	type pair struct{ g, r role.ID }
	var pairs []pair
	seen := make(map[role.ID]bool)
	var roleIDs []role.ID
	for rows.Next() {
		var gstr, rstr string
		if err := rows.Scan(&gstr, &rstr); err != nil {
			return nil, fmt.Errorf("failed to scan team role binding: %w", err)
		}
		g, err := role.ParseID(gstr)
		if err != nil {
			return nil, err
		}
		rid, err := role.ParseID(rstr)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, pair{g, rid})
		if !seen[rid] {
			seen[rid] = true
			roleIDs = append(roleIDs, rid)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	roles, err := r.ListByIDs(ctx, tenantID, roleIDs)
	if err != nil {
		return nil, err
	}
	byID := make(map[role.ID]*role.Role, len(roles))
	for _, ro := range roles {
		byID[ro.ID()] = ro
	}
	for _, p := range pairs {
		if ro, ok := byID[p.r]; ok {
			out[p.g] = append(out[p.g], ro)
		}
	}
	return out, nil
}

// queryRoles runs the role select with the given WHERE/ORDER clause and
// loads every permission in one batch (no per-role query).
func (r *RoleRepository) queryRoles(ctx context.Context, clause string, args ...any) ([]*role.Role, error) {
	query := `
		SELECT id, tenant_id, slug, name, description, is_system,
		       hierarchy_level, has_full_data_access, created_at, updated_at, created_by,
		       template_id, template_version, template_permissions, managed_group_id, ai_level
		FROM roles ` + clause

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list roles: %w", err)
	}
	defer rows.Close()

	// First pass: collect role data and IDs
	type roleData struct {
		roleID            string
		dbTenantID        sql.NullString
		slug              string
		name              string
		description       sql.NullString
		isSystem          bool
		hierarchyLevel    int
		hasFullDataAccess bool
		createdAt         time.Time
		updatedAt         time.Time
		createdBy         sql.NullString
		tpl               roleTemplateRow
	}

	var roleDataList []roleData
	var roleIDs []string

	for rows.Next() {
		var rd roleData
		if err := rows.Scan(&rd.roleID, &rd.dbTenantID, &rd.slug, &rd.name, &rd.description,
			&rd.isSystem, &rd.hierarchyLevel, &rd.hasFullDataAccess,
			&rd.createdAt, &rd.updatedAt, &rd.createdBy,
			&rd.tpl.id, &rd.tpl.version, &rd.tpl.permissions, &rd.tpl.managed, &rd.tpl.aiLevel); err != nil {
			return nil, fmt.Errorf("failed to scan role: %w", err)
		}
		roleDataList = append(roleDataList, rd)
		roleIDs = append(roleIDs, rd.roleID)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Batch load all permissions in single query
	permissionsMap, err := r.getPermissionsBatch(ctx, roleIDs)
	if err != nil {
		return nil, err
	}

	// Second pass: reconstruct roles with permissions
	roles := make([]*role.Role, 0, len(roleDataList))
	for _, rd := range roleDataList {
		permissions := permissionsMap[rd.roleID]

		ro, err := r.reconstructRole(rd.roleID, rd.dbTenantID, rd.slug, rd.name, rd.description,
			rd.isSystem, rd.hierarchyLevel, rd.hasFullDataAccess,
			permissions, rd.createdAt, rd.updatedAt, rd.createdBy)
		if err != nil {
			return nil, err
		}
		rd.tpl.apply(ro)
		roles = append(roles, ro)
	}

	return roles, nil
}

// ListSystemRoles returns only system roles.
// OPTIMIZED: Uses batch permission loading to avoid N+1 queries.
func (r *RoleRepository) ListSystemRoles(ctx context.Context) ([]*role.Role, error) {
	query := `
		SELECT id, tenant_id, slug, name, description, is_system,
		       hierarchy_level, has_full_data_access, created_at, updated_at, created_by
		FROM roles
		WHERE is_system = TRUE AND tenant_id IS NULL
		ORDER BY hierarchy_level DESC
	`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to list system roles: %w", err)
	}
	defer rows.Close()

	// First pass: collect role data and IDs
	type roleData struct {
		roleID            string
		dbTenantID        sql.NullString
		slug              string
		name              string
		description       sql.NullString
		isSystem          bool
		hierarchyLevel    int
		hasFullDataAccess bool
		createdAt         time.Time
		updatedAt         time.Time
		createdBy         sql.NullString
	}

	var roleDataList []roleData
	var roleIDs []string

	for rows.Next() {
		var rd roleData
		if err := rows.Scan(&rd.roleID, &rd.dbTenantID, &rd.slug, &rd.name, &rd.description,
			&rd.isSystem, &rd.hierarchyLevel, &rd.hasFullDataAccess,
			&rd.createdAt, &rd.updatedAt, &rd.createdBy); err != nil {
			return nil, fmt.Errorf("failed to scan role: %w", err)
		}
		roleDataList = append(roleDataList, rd)
		roleIDs = append(roleIDs, rd.roleID)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Batch load all permissions in single query
	permissionsMap, err := r.getPermissionsBatch(ctx, roleIDs)
	if err != nil {
		return nil, err
	}

	// Second pass: reconstruct roles with permissions
	roles := make([]*role.Role, 0, len(roleDataList))
	for _, rd := range roleDataList {
		permissions := permissionsMap[rd.roleID]

		ro, err := r.reconstructRole(rd.roleID, rd.dbTenantID, rd.slug, rd.name, rd.description,
			rd.isSystem, rd.hierarchyLevel, rd.hasFullDataAccess,
			permissions, rd.createdAt, rd.updatedAt, rd.createdBy)
		if err != nil {
			return nil, err
		}
		roles = append(roles, ro)
	}

	return roles, nil
}

// Update updates a role.
func (r *RoleRepository) Update(ctx context.Context, ro *role.Role) error {
	if ro.IsSystem() {
		return role.ErrCannotModifySystemRole
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Update role
	query := `
		UPDATE roles
		SET name = $2, description = $3, hierarchy_level = $4,
		    has_full_data_access = $5, updated_at = $6,
		    template_id = $8, template_version = $9, template_permissions = $10
		WHERE id = $1 AND is_system = FALSE AND tenant_id = $7
	`
	tplID, tplVersion, tplPerms := roleTemplateColumns(ro)

	if ro.TenantID() == nil {
		return role.ErrRoleNotFound
	}
	result, err := tx.ExecContext(ctx, query,
		ro.ID().String(),
		ro.Name(),
		ro.Description(),
		ro.HierarchyLevel(),
		ro.HasFullDataAccess(),
		ro.UpdatedAt(),
		ro.TenantID().String(),
		tplID, tplVersion, tplPerms,
	)
	if err != nil {
		return fmt.Errorf("failed to update role: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return role.ErrRoleNotFound
	}

	// Replace permissions - delete old and batch insert new
	_, err = tx.ExecContext(ctx, "DELETE FROM role_permissions WHERE role_id = $1", ro.ID().String())
	if err != nil {
		return fmt.Errorf("failed to delete old permissions: %w", err)
	}

	if err := r.insertPermissionsBatch(ctx, tx, ro.ID().String(), ro.Permissions()); err != nil {
		return err
	}

	return tx.Commit()
}

// Delete deletes a role.
//
// The guard (non-system, no user assignments) is enforced inside the DELETE
// itself rather than as separate SELECT checks. A prior implementation did
// SELECT is_system → CountUsersWithRole → DELETE as three statements, which
// left a TOCTOU window: a role could gain a user (INSERT into user_roles)
// between the count check and the delete, and it would still be deleted while
// a live user_roles row referenced it. The conditional DELETE closes that
// window — the row is only removed if it is non-system AND unreferenced,
// evaluated atomically as the DELETE locates its target. When nothing is
// deleted a single diagnostic SELECT determines which precondition failed so
// the caller still gets the same ErrRoleNotFound / ErrCannotDeleteSystemRole /
// ErrRoleInUse semantics as before.
func (r *RoleRepository) Delete(ctx context.Context, tenantID, id role.ID) error {
	// Delete only when tenantID's, non-system and unreferenced (cascade
	// handles role_permissions).
	const deleteQuery = `
		DELETE FROM roles
		WHERE id = $1
		  AND tenant_id = $2
		  AND is_system = false
		  AND NOT EXISTS (SELECT 1 FROM user_roles WHERE role_id = $1)
		  AND NOT EXISTS (SELECT 1 FROM group_role_bindings WHERE role_id = $1)`

	res, err := r.db.ExecContext(ctx, deleteQuery, id.String(), tenantID.String())
	if err != nil {
		return fmt.Errorf("failed to delete role: %w", err)
	}

	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rows > 0 {
		return nil
	}

	// Nothing was deleted — establish why to preserve the original error semantics.
	var isSystem bool
	err = r.db.QueryRowContext(ctx,
		"SELECT is_system FROM roles WHERE id = $1 AND (tenant_id = $2 OR tenant_id IS NULL)",
		id.String(), tenantID.String()).Scan(&isSystem)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return role.ErrRoleNotFound
		}
		return fmt.Errorf("failed to check role: %w", err)
	}
	if isSystem {
		return role.ErrCannotDeleteSystemRole
	}
	// Non-system role still present ⇒ it must have at least one user assignment.
	return role.ErrRoleInUse
}

// GetUserRoles returns the roles assigned to a user in a tenant, without the one
// that puts them on the list of who can use AI (AIAccessRepository).
// OPTIMIZED: Uses batch permission loading to avoid N+1 queries.
func (r *RoleRepository) GetUserRoles(ctx context.Context, tenantID, userID role.ID) ([]*role.Role, error) {
	query := `
		SELECT r.id, r.tenant_id, r.slug, r.name, r.description, r.is_system,
		       r.hierarchy_level, r.has_full_data_access, r.created_at, r.updated_at, r.created_by
		FROM roles r
		JOIN user_roles ur ON ur.role_id = r.id
		WHERE ur.tenant_id = $1 AND ur.user_id = $2 AND r.ai_level IS NULL
		ORDER BY r.hierarchy_level DESC
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), userID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to get user roles: %w", err)
	}
	defer rows.Close()

	// First pass: collect role data and IDs
	type roleData struct {
		roleID            string
		dbTenantID        sql.NullString
		slug              string
		name              string
		description       sql.NullString
		isSystem          bool
		hierarchyLevel    int
		hasFullDataAccess bool
		createdAt         time.Time
		updatedAt         time.Time
		createdBy         sql.NullString
	}

	var roleDataList []roleData
	var roleIDs []string

	for rows.Next() {
		var rd roleData
		if err := rows.Scan(&rd.roleID, &rd.dbTenantID, &rd.slug, &rd.name, &rd.description,
			&rd.isSystem, &rd.hierarchyLevel, &rd.hasFullDataAccess,
			&rd.createdAt, &rd.updatedAt, &rd.createdBy); err != nil {
			return nil, fmt.Errorf("failed to scan role: %w", err)
		}
		roleDataList = append(roleDataList, rd)
		roleIDs = append(roleIDs, rd.roleID)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Batch load all permissions in single query
	permissionsMap, err := r.getPermissionsBatch(ctx, roleIDs)
	if err != nil {
		return nil, err
	}

	// Second pass: reconstruct roles with permissions
	roles := make([]*role.Role, 0, len(roleDataList))
	for _, rd := range roleDataList {
		permissions := permissionsMap[rd.roleID]

		ro, err := r.reconstructRole(rd.roleID, rd.dbTenantID, rd.slug, rd.name, rd.description,
			rd.isSystem, rd.hierarchyLevel, rd.hasFullDataAccess,
			permissions, rd.createdAt, rd.updatedAt, rd.createdBy)
		if err != nil {
			return nil, err
		}
		roles = append(roles, ro)
	}

	return roles, nil
}

// GetUsersRoles returns all roles for multiple users in ONE round trip.
// Used by enrichMembersWithRoles in the tenant member list handler to
// avoid the N+1 pattern of calling GetUserRoles per member. The
// returned map keys are user IDs (string form); each value contains
// the roles assigned to that user, ordered by hierarchy_level DESC.
func (r *RoleRepository) GetUsersRoles(
	ctx context.Context, tenantID role.ID, userIDs []role.ID,
) (map[string][]*role.Role, error) {
	result := make(map[string][]*role.Role, len(userIDs))
	if len(userIDs) == 0 {
		return result, nil
	}

	// Convert to []string for pq.Array
	userIDStrs := make([]string, len(userIDs))
	for i, id := range userIDs {
		userIDStrs[i] = id.String()
	}

	query := `
		SELECT ur.user_id,
		       r.id, r.tenant_id, r.slug, r.name, r.description, r.is_system,
		       r.hierarchy_level, r.has_full_data_access,
		       r.created_at, r.updated_at, r.created_by
		FROM roles r
		JOIN user_roles ur ON ur.role_id = r.id
		WHERE ur.tenant_id = $1 AND ur.user_id = ANY($2::uuid[])
		ORDER BY ur.user_id, r.hierarchy_level DESC
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), pq.Array(userIDStrs))
	if err != nil {
		return nil, fmt.Errorf("failed to get users roles: %w", err)
	}
	defer rows.Close()

	// First pass: collect role data per user, accumulate role IDs for
	// the batch permissions load below.
	type rowData struct {
		userID            string
		roleID            string
		dbTenantID        sql.NullString
		slug              string
		name              string
		description       sql.NullString
		isSystem          bool
		hierarchyLevel    int
		hasFullDataAccess bool
		createdAt         time.Time
		updatedAt         time.Time
		createdBy         sql.NullString
	}

	var rowsData []rowData
	roleIDSet := make(map[string]struct{})

	for rows.Next() {
		var rd rowData
		if err := rows.Scan(
			&rd.userID,
			&rd.roleID, &rd.dbTenantID, &rd.slug, &rd.name, &rd.description,
			&rd.isSystem, &rd.hierarchyLevel, &rd.hasFullDataAccess,
			&rd.createdAt, &rd.updatedAt, &rd.createdBy,
		); err != nil {
			return nil, fmt.Errorf("failed to scan user role: %w", err)
		}
		rowsData = append(rowsData, rd)
		roleIDSet[rd.roleID] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate user roles: %w", err)
	}

	if len(rowsData) == 0 {
		return result, nil
	}

	// Batch-load permissions for the unique set of role IDs once,
	// instead of once per role per user.
	roleIDs := make([]string, 0, len(roleIDSet))
	for id := range roleIDSet {
		roleIDs = append(roleIDs, id)
	}
	permissionsMap, err := r.getPermissionsBatch(ctx, roleIDs)
	if err != nil {
		return nil, err
	}

	// Second pass: reconstruct roles and group by user.
	for _, rd := range rowsData {
		permissions := permissionsMap[rd.roleID]
		ro, err := r.reconstructRole(
			rd.roleID, rd.dbTenantID, rd.slug, rd.name, rd.description,
			rd.isSystem, rd.hierarchyLevel, rd.hasFullDataAccess,
			permissions, rd.createdAt, rd.updatedAt, rd.createdBy,
		)
		if err != nil {
			return nil, err
		}
		result[rd.userID] = append(result[rd.userID], ro)
	}

	return result, nil
}

// GetUserPermissions returns all permissions for a user (UNION of all roles).
func (r *RoleRepository) GetUserPermissions(ctx context.Context, tenantID, userID role.ID) ([]string, error) {
	// Join permissions and require is_active so a permission deactivated in the
	// catalog stops granting access even though old role_permissions rows
	// still reference it (AUTHZ-08). Behavior-preserving today (every seeded
	// permission is active); closes the latent gap where deactivation would
	// silently keep granting via the enforcement path.
	query := `
		SELECT DISTINCT rp.permission_id
		FROM v_user_role_grants ur
		JOIN role_permissions rp ON rp.role_id = ur.role_id
		JOIN permissions p ON p.id = rp.permission_id AND p.is_active = TRUE
		WHERE ur.tenant_id = $1 AND ur.user_id = $2
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), userID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to get user permissions: %w", err)
	}
	defer rows.Close()

	var permissions []string
	for rows.Next() {
		var permID string
		if err := rows.Scan(&permID); err != nil {
			return nil, fmt.Errorf("failed to scan permission: %w", err)
		}
		permissions = append(permissions, permID)
	}

	return aiperm.CanonicalAll(permissions), rows.Err()
}

// HasFullDataAccess checks if user has full data access.
func (r *RoleRepository) HasFullDataAccess(ctx context.Context, tenantID, userID role.ID) (bool, error) {
	query := `
		SELECT EXISTS (
			SELECT 1
			FROM v_user_role_grants ur
			JOIN roles r ON r.id = ur.role_id
			WHERE ur.tenant_id = $1 AND ur.user_id = $2 AND r.has_full_data_access = TRUE
		)
	`

	var hasAccess bool
	err := r.db.QueryRowContext(ctx, query, tenantID.String(), userID.String()).Scan(&hasAccess)
	if err != nil {
		return false, fmt.Errorf("failed to check full data access: %w", err)
	}

	return hasAccess, nil
}

// AssignRole assigns a role to a user.
func (r *RoleRepository) AssignRole(ctx context.Context, tenantID, userID, roleID role.ID, assignedBy *role.ID) error {
	query := `
		INSERT INTO user_roles (user_id, tenant_id, role_id, assigned_by, assigned_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (user_id, tenant_id, role_id) DO NOTHING
	`

	var assignedByStr sql.NullString
	if assignedBy != nil {
		assignedByStr = sql.NullString{String: assignedBy.String(), Valid: true}
	}

	_, err := r.db.ExecContext(ctx, query,
		userID.String(),
		tenantID.String(),
		roleID.String(),
		assignedByStr,
		time.Now(),
	)
	if err != nil {
		return fmt.Errorf("failed to assign role: %w", err)
	}

	return nil
}

// RemoveRole removes a role from a user.
func (r *RoleRepository) RemoveRole(ctx context.Context, tenantID, userID, roleID role.ID) error {
	query := `
		DELETE FROM user_roles
		WHERE tenant_id = $1 AND user_id = $2 AND role_id = $3
	`

	result, err := r.db.ExecContext(ctx, query, tenantID.String(), userID.String(), roleID.String())
	if err != nil {
		return fmt.Errorf("failed to remove role: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return role.ErrUserRoleNotFound
	}

	return nil
}

// SetUserRoles replaces all roles for a user. Whether they can use AI is not
// decided here and stays (AIAccessRepository).
// OPTIMIZED: Uses batch insert instead of inserting one by one.
func (r *RoleRepository) SetUserRoles(ctx context.Context, tenantID, userID role.ID, roleIDs []role.ID, assignedBy *role.ID) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Delete existing roles
	_, err = tx.ExecContext(ctx,
		`DELETE FROM user_roles WHERE tenant_id = $1 AND user_id = $2
		   AND NOT EXISTS (SELECT 1 FROM roles r WHERE r.id = role_id AND r.ai_level IS NOT NULL)`,
		tenantID.String(), userID.String(),
	)
	if err != nil {
		return fmt.Errorf("failed to delete existing roles: %w", err)
	}

	// Batch insert new roles
	if len(roleIDs) > 0 {
		var assignedByStr sql.NullString
		if assignedBy != nil {
			assignedByStr = sql.NullString{String: assignedBy.String(), Valid: true}
		}

		// Convert role.ID slice to string slice
		roleIDStrs := make([]string, len(roleIDs))
		for i, rid := range roleIDs {
			roleIDStrs[i] = rid.String()
		}

		if err := r.insertUserRolesForUserBatch(ctx, tx, tenantID.String(), userID.String(), roleIDStrs, assignedByStr, time.Now()); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// BulkAssignRoleToUsers assigns a role to multiple users at once.
// OPTIMIZED: Uses batch insert instead of inserting one by one.
func (r *RoleRepository) BulkAssignRoleToUsers(ctx context.Context, tenantID, roleID role.ID, userIDs []role.ID, assignedBy *role.ID) error {
	if len(userIDs) == 0 {
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var assignedByStr sql.NullString
	if assignedBy != nil {
		assignedByStr = sql.NullString{String: assignedBy.String(), Valid: true}
	}

	// Convert role.ID slice to string slice
	userIDStrs := make([]string, len(userIDs))
	for i, uid := range userIDs {
		userIDStrs[i] = uid.String()
	}

	// Batch insert all user roles in single query
	if err := r.insertUserRolesBatch(ctx, tx, tenantID.String(), roleID.String(), userIDStrs, assignedByStr, time.Now()); err != nil {
		return err
	}

	return tx.Commit()
}

// ListRoleHolderIDs returns every user who holds the role in the tenant,
// directly or through a team (v_user_role_grants): the users whose cached
// permissions a change to the role must invalidate.
func (r *RoleRepository) ListRoleHolderIDs(ctx context.Context, tenantID, roleID role.ID) ([]role.ID, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT DISTINCT user_id FROM v_user_role_grants WHERE tenant_id = $1 AND role_id = $2`,
		tenantID.String(), roleID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to list role holders: %w", err)
	}
	defer rows.Close()
	var out []role.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("failed to scan role holder: %w", err)
		}
		id, err := role.ParseID(s)
		if err != nil {
			return nil, fmt.Errorf("role holder id: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListRoleMembers returns all users who have a specific role.
func (r *RoleRepository) ListRoleMembers(ctx context.Context, tenantID, roleID role.ID) ([]*role.UserRole, error) {
	query := `
		SELECT ur.id, ur.user_id, ur.tenant_id, ur.role_id, ur.assigned_at, ur.assigned_by,
		       u.name, u.email, u.avatar_url
		FROM user_roles ur
		JOIN users u ON u.id = ur.user_id
		WHERE ur.tenant_id = $1 AND ur.role_id = $2
		ORDER BY ur.assigned_at DESC
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), roleID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to list role members: %w", err)
	}
	defer rows.Close()

	var members []*role.UserRole
	for rows.Next() {
		var (
			id            string
			userID        string
			dbTenantID    string
			dbRoleID      string
			assignedAt    time.Time
			assignedBy    sql.NullString
			userName      sql.NullString
			userEmail     string
			userAvatarURL sql.NullString
		)

		if err := rows.Scan(&id, &userID, &dbTenantID, &dbRoleID, &assignedAt, &assignedBy,
			&userName, &userEmail, &userAvatarURL); err != nil {
			return nil, fmt.Errorf("failed to scan user role: %w", err)
		}

		urID, _ := role.ParseID(id)
		urUserID, _ := role.ParseID(userID)
		urTenantID, _ := role.ParseID(dbTenantID)
		urRoleID, _ := role.ParseID(dbRoleID)

		var assignedByID *role.ID
		if assignedBy.Valid {
			id, _ := role.ParseID(assignedBy.String)
			assignedByID = &id
		}

		members = append(members, &role.UserRole{
			ID:            urID,
			UserID:        urUserID,
			TenantID:      urTenantID,
			RoleID:        urRoleID,
			AssignedAt:    assignedAt,
			AssignedBy:    assignedByID,
			UserName:      userName.String,
			UserEmail:     userEmail,
			UserAvatarURL: userAvatarURL.String,
		})
	}

	return members, rows.Err()
}

// CountUsersWithRole returns the count of users with a specific role.
func (r *RoleRepository) CountUsersWithRole(ctx context.Context, roleID role.ID) (int, error) {
	query := `SELECT COUNT(*) FROM user_roles WHERE role_id = $1`

	var count int
	err := r.db.QueryRowContext(ctx, query, roleID.String()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count users: %w", err)
	}

	return count, nil
}

// CountHoldersByRole counts the distinct users holding each role in the tenant
// (direct assignments and team bindings, v_user_role_grants), one GROUP BY for
// every role of the list.
func (r *RoleRepository) CountHoldersByRole(ctx context.Context, tenantID role.ID) (map[role.ID]role.HolderCount, error) {
	// TeamOnly: a team grant of a user who has no direct assignment of the
	// same role in the same tenant.
	rows, err := r.db.QueryContext(ctx,
		`SELECT g.role_id, COUNT(DISTINCT g.user_id),
		        COUNT(DISTINCT g.user_id) FILTER (WHERE g.source = 'group' AND NOT EXISTS (
		            SELECT 1 FROM user_roles ur
		             WHERE ur.tenant_id = g.tenant_id AND ur.user_id = g.user_id AND ur.role_id = g.role_id))
		   FROM v_user_role_grants g
		  WHERE g.tenant_id = $1
		  GROUP BY g.role_id`, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to count role holders: %w", err)
	}
	defer rows.Close()
	out := make(map[role.ID]role.HolderCount)
	for rows.Next() {
		var s string
		var n, teamOnly int
		if err := rows.Scan(&s, &n, &teamOnly); err != nil {
			return nil, fmt.Errorf("failed to scan role holder count: %w", err)
		}
		id, err := role.ParseID(s)
		if err != nil {
			return nil, fmt.Errorf("role id: %w", err)
		}
		out[id] = role.HolderCount{Total: n, TeamOnly: teamOnly}
	}
	return out, rows.Err()
}

// CountPendingApprovals counts the tenant's finding approval requests that are
// pending and not expired.
func (r *RoleRepository) CountPendingApprovals(ctx context.Context, tenantID role.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM finding_status_approvals
		  WHERE tenant_id = $1 AND status = 'pending'
		    AND (expires_at IS NULL OR expires_at > now())`, tenantID.String()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("failed to count pending approvals: %w", err)
	}
	return n, nil
}

// Helper methods

func (r *RoleRepository) getPermissions(ctx context.Context, roleID role.ID) ([]string, error) {
	query := `SELECT permission_id FROM role_permissions WHERE role_id = $1`

	rows, err := r.db.QueryContext(ctx, query, roleID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to get permissions: %w", err)
	}
	defer rows.Close()

	var permissions []string
	for rows.Next() {
		var permID string
		if err := rows.Scan(&permID); err != nil {
			return nil, fmt.Errorf("failed to scan permission: %w", err)
		}
		permissions = append(permissions, permID)
	}

	return aiperm.CanonicalAll(permissions), rows.Err()
}

// getPermissionsBatch fetches permissions for multiple role IDs in a single query.
// Returns a map of roleID -> []permissions to avoid N+1 queries.
func (r *RoleRepository) getPermissionsBatch(ctx context.Context, roleIDs []string) (map[string][]string, error) {
	if len(roleIDs) == 0 {
		return make(map[string][]string), nil
	}

	// Build placeholders for IN clause
	placeholders := make([]string, len(roleIDs))
	args := make([]any, len(roleIDs))
	for i, id := range roleIDs {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}

	query := fmt.Sprintf(`
		SELECT role_id, permission_id
		FROM role_permissions
		WHERE role_id IN (%s)
		ORDER BY role_id, permission_id
	`, joinStrings(placeholders, ", "))

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to get permissions batch: %w", err)
	}
	defer rows.Close()

	// Initialize map with empty slices for all roleIDs
	result := make(map[string][]string, len(roleIDs))
	for _, id := range roleIDs {
		result[id] = []string{}
	}

	for rows.Next() {
		var roleID, permID string
		if err := rows.Scan(&roleID, &permID); err != nil {
			return nil, fmt.Errorf("failed to scan permission: %w", err)
		}
		// A role holding both spellings counts the permission once.
		if !aiperm.Contains(result[roleID], permID) {
			result[roleID] = append(result[roleID], aiperm.Canonical(permID))
		}
	}

	return result, rows.Err()
}

// insertPermissionsBatch inserts multiple permissions for a role in a single query.
func (r *RoleRepository) insertPermissionsBatch(ctx context.Context, tx *sql.Tx, roleID string, permissions []string) error {
	// The database holds the stored spelling, each permission once.
	permissions = aiperm.StoredAll(permissions)
	if len(permissions) == 0 {
		return nil
	}

	// Build batch INSERT query
	valueStrings := make([]string, len(permissions))
	valueArgs := make([]any, len(permissions)+1)
	valueArgs[0] = roleID

	for i, permID := range permissions {
		valueStrings[i] = fmt.Sprintf("($1, $%d)", i+2)
		valueArgs[i+1] = permID
	}

	//nolint:gosec // G201: SQL formatting is safe - using parameterized placeholders, not user input
	query := fmt.Sprintf(`
		INSERT INTO role_permissions (role_id, permission_id)
		VALUES %s
	`, joinStrings(valueStrings, ", "))

	_, err := tx.ExecContext(ctx, query, valueArgs...)
	if err != nil {
		return fmt.Errorf("failed to batch insert permissions: %w", err)
	}

	return nil
}

// insertUserRolesBatch inserts multiple user_roles in a single query.
func (r *RoleRepository) insertUserRolesBatch(ctx context.Context, tx *sql.Tx, tenantID, roleID string, userIDs []string, assignedBy sql.NullString, assignedAt time.Time) error {
	if len(userIDs) == 0 {
		return nil
	}

	// Build batch INSERT query with ON CONFLICT
	valueStrings := make([]string, len(userIDs))
	valueArgs := make([]any, 4+len(userIDs))
	valueArgs[0] = tenantID
	valueArgs[1] = roleID
	valueArgs[2] = assignedBy
	valueArgs[3] = assignedAt

	for i, userID := range userIDs {
		valueStrings[i] = fmt.Sprintf("($%d, $1, $2, $3, $4)", i+5)
		valueArgs[i+4] = userID
	}

	//nolint:gosec // G201: SQL formatting is safe - using parameterized placeholders, not user input
	query := fmt.Sprintf(`
		INSERT INTO user_roles (user_id, tenant_id, role_id, assigned_by, assigned_at)
		VALUES %s
		ON CONFLICT (user_id, tenant_id, role_id) DO NOTHING
	`, joinStrings(valueStrings, ", "))

	_, err := tx.ExecContext(ctx, query, valueArgs...)
	if err != nil {
		return fmt.Errorf("failed to batch insert user roles: %w", err)
	}

	return nil
}

// insertUserRolesForUserBatch inserts multiple roles for a single user in a single query.
// Used by SetUserRoles.
func (r *RoleRepository) insertUserRolesForUserBatch(ctx context.Context, tx *sql.Tx, tenantID, userID string, roleIDs []string, assignedBy sql.NullString, assignedAt time.Time) error {
	if len(roleIDs) == 0 {
		return nil
	}

	// Build batch INSERT query
	valueStrings := make([]string, len(roleIDs))
	valueArgs := make([]any, 4+len(roleIDs))
	valueArgs[0] = userID
	valueArgs[1] = tenantID
	valueArgs[2] = assignedBy
	valueArgs[3] = assignedAt

	for i, roleID := range roleIDs {
		valueStrings[i] = fmt.Sprintf("($1, $2, $%d, $3, $4)", i+5)
		valueArgs[i+4] = roleID
	}

	//nolint:gosec // G201: SQL formatting is safe - using parameterized placeholders, not user input
	query := fmt.Sprintf(`
		INSERT INTO user_roles (user_id, tenant_id, role_id, assigned_by, assigned_at)
		VALUES %s
	`, joinStrings(valueStrings, ", "))

	_, err := tx.ExecContext(ctx, query, valueArgs...)
	if err != nil {
		return fmt.Errorf("failed to batch insert user roles: %w", err)
	}

	return nil
}

// joinStrings is defined in dashboard_repository.go (same package)

func (r *RoleRepository) reconstructRole(
	roleID string,
	tenantID sql.NullString,
	slug string,
	name string,
	description sql.NullString,
	isSystem bool,
	hierarchyLevel int,
	hasFullDataAccess bool,
	permissions []string,
	createdAt time.Time,
	updatedAt time.Time,
	createdBy sql.NullString,
) (*role.Role, error) {
	id, err := role.ParseID(roleID)
	if err != nil {
		return nil, fmt.Errorf("invalid role id: %w", err)
	}

	var tid *role.ID
	if tenantID.Valid {
		parsedTID, err := role.ParseID(tenantID.String)
		if err != nil {
			return nil, fmt.Errorf("invalid tenant id: %w", err)
		}
		tid = &parsedTID
	}

	var createdByID *role.ID
	if createdBy.Valid {
		parsedCB, err := role.ParseID(createdBy.String)
		if err != nil {
			return nil, fmt.Errorf("invalid created_by id: %w", err)
		}
		createdByID = &parsedCB
	}

	if isSystem {
		slug = rolekey.Stored(slug)
	}

	return role.Reconstruct(
		id,
		tid,
		slug,
		name,
		description.String,
		isSystem,
		hierarchyLevel,
		hasFullDataAccess,
		permissions,
		createdAt,
		updatedAt,
		createdByID,
	), nil
}

// roleTemplateRow holds the template origin columns of a role row.
type roleTemplateRow struct {
	id          sql.NullString
	version     sql.NullInt32
	permissions pq.StringArray
	managed     sql.NullString
	aiLevel     sql.NullString
}

// apply sets the template origin on ro when the row has one.
func (t roleTemplateRow) apply(ro *role.Role) {
	if t.aiLevel.Valid {
		ro.MarkAIAccess()
	}
	if t.managed.Valid {
		if g, err := role.ParseID(t.managed.String); err == nil {
			ro.SetManagedGroup(&g)
		}
	}
	if !t.id.Valid || t.id.String == "" {
		return
	}
	ro.SetTemplate(&role.TemplateOrigin{
		ID:          t.id.String,
		Version:     int(t.version.Int32),
		Permissions: []string(t.permissions),
	})
}

// roleTemplateColumns returns the template origin columns to write for ro.
func roleTemplateColumns(ro *role.Role) (sql.NullString, sql.NullInt32, any) {
	t := ro.Template()
	if t == nil {
		return sql.NullString{}, sql.NullInt32{}, nil
	}
	var v int32
	if t.Version > 0 && t.Version <= math.MaxInt32 {
		v = int32(t.Version) //nolint:gosec // bounded just above
	}
	perms := t.Permissions
	if perms == nil {
		perms = []string{} // the check constraint wants an array, even an empty one
	}
	return sql.NullString{String: t.ID, Valid: true}, sql.NullInt32{Int32: v, Valid: true}, pq.Array(aiperm.StoredAll(perms))
}

// Ensure RoleRepository implements role.Repository
var _ role.Repository = (*RoleRepository)(nil)
