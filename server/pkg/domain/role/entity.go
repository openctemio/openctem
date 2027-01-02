// Package role provides domain entities for role-based access control.
// Roles define what actions users can perform (permissions).
// Users can have multiple roles, and permissions are the union of all roles.
package role

import (
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
)

// ID represents a unique role identifier.
type ID uuid.UUID

// String returns the string representation of the ID.
func (id ID) String() string {
	return uuid.UUID(id).String()
}

// IsZero checks if the ID is empty/zero.
func (id ID) IsZero() bool {
	return uuid.UUID(id) == uuid.Nil
}

// ParseID parses a string to a role ID.
func ParseID(s string) (ID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return ID{}, err
	}
	return ID(id), nil
}

// NewID generates a new time-sortable role ID (UUID v7).
func NewID() ID {
	id, err := uuid.NewV7()
	if err != nil {
		return ID(uuid.New())
	}
	return ID(id)
}

// MustParseID parses a string to a role ID, panics on error.
func MustParseID(s string) ID {
	id, err := ParseID(s)
	if err != nil {
		panic(err)
	}
	return id
}

// System role IDs (fixed UUIDs for system roles).
var (
	OwnerRoleID   = MustParseID("00000000-0000-0000-0000-000000000001")
	AdminRoleID   = MustParseID("00000000-0000-0000-0000-000000000002")
	MemberRoleID  = MustParseID("00000000-0000-0000-0000-000000000003")
	ViewerRoleID  = MustParseID("00000000-0000-0000-0000-000000000004")
	FixerRoleID   = MustParseID("00000000-0000-0000-0000-000000000011")
	FixLeadRoleID = MustParseID("00000000-0000-0000-0000-000000000012")
)

// Role represents a role entity that defines a set of permissions.
type Role struct {
	id                ID
	tenantID          *ID // nil = system role (global)
	slug              string
	name              string
	description       string
	isSystem          bool
	hierarchyLevel    int
	hasFullDataAccess bool
	permissions       []string
	createdAt         time.Time
	updatedAt         time.Time
	createdBy         *ID
	// template is the role template this custom role was created from, if
	// any: the template id, the version taken and the permissions the
	// template had at that version. The role's own permissions may differ
	// (the role is the organization's to edit).
	template *TemplateOrigin
	// managedGroupID is the team that owns a managed role (team access
	// presets): created, upgraded and deleted only through the team's access
	// settings. Nil for a role managed by hand.
	managedGroupID *ID
	// aiAccess marks a role that puts its holders on the list of who can use
	// AI, changed only through that list.
	aiAccess bool
}

// TemplateOrigin records which version of a role template a custom role was
// created from (or last updated to), and the template's permissions at that
// version. Comparing them with the current template gives the update an
// editor may apply; the role never changes by itself.
type TemplateOrigin struct {
	ID          string
	Version     int
	Permissions []string
}

// Template returns the template origin, or nil for a role not created from
// a template.
func (r *Role) Template() *TemplateOrigin {
	if r.template == nil {
		return nil
	}
	t := *r.template
	t.Permissions = append([]string(nil), r.template.Permissions...)
	return &t
}

// ManagedGroupID returns the team that owns the role when it is a managed
// role, or nil.
func (r *Role) ManagedGroupID() *ID {
	if r.managedGroupID == nil {
		return nil
	}
	g := *r.managedGroupID
	return &g
}

// IsManaged reports whether the role is owned by a team's access settings.
func (r *Role) IsManaged() bool { return r.managedGroupID != nil }

// IsAIAccess reports whether the role belongs to the list of who can use AI.
func (r *Role) IsAIAccess() bool { return r.aiAccess }

// MarkAIAccess marks the role as one of that list (load from persistence).
func (r *Role) MarkAIAccess() { r.aiAccess = true }

// SetManagedGroup marks the role as owned by team g (nil clears it).
func (r *Role) SetManagedGroup(g *ID) {
	if g == nil {
		r.managedGroupID = nil
		return
	}
	c := *g
	r.managedGroupID = &c
}

// SetTemplate records the template origin (create from a template, apply a
// template update, or load from persistence). Nil clears it.
func (r *Role) SetTemplate(t *TemplateOrigin) {
	if t == nil || t.ID == "" {
		r.template = nil
		return
	}
	c := *t
	c.Permissions = aiperm.CanonicalAll(t.Permissions)
	r.template = &c
}

// New creates a new custom role for a tenant.
func New(
	tenantID ID,
	slug string,
	name string,
	description string,
	hierarchyLevel int,
	hasFullDataAccess bool,
	permissions []string,
	createdBy ID,
) *Role {
	now := time.Now()
	return &Role{
		id:                NewID(),
		tenantID:          &tenantID,
		slug:              slug,
		name:              name,
		description:       description,
		isSystem:          false, // Custom roles are never system roles
		hierarchyLevel:    hierarchyLevel,
		hasFullDataAccess: hasFullDataAccess,
		permissions:       aiperm.CanonicalAll(permissions),
		createdAt:         now,
		updatedAt:         now,
		createdBy:         &createdBy,
	}
}

// Reconstruct creates a role from persistence data.
func Reconstruct(
	id ID,
	tenantID *ID,
	slug string,
	name string,
	description string,
	isSystem bool,
	hierarchyLevel int,
	hasFullDataAccess bool,
	permissions []string,
	createdAt time.Time,
	updatedAt time.Time,
	createdBy *ID,
) *Role {
	return &Role{
		id:                id,
		tenantID:          tenantID,
		slug:              slug,
		name:              name,
		description:       description,
		isSystem:          isSystem,
		hierarchyLevel:    hierarchyLevel,
		hasFullDataAccess: hasFullDataAccess,
		permissions:       aiperm.CanonicalAll(permissions),
		createdAt:         createdAt,
		updatedAt:         updatedAt,
		createdBy:         createdBy,
	}
}

// Getters

// ID returns the role ID.
func (r *Role) ID() ID { return r.id }

// TenantID returns the tenant ID (nil for system roles).
func (r *Role) TenantID() *ID { return r.tenantID }

// Slug returns the role slug.
func (r *Role) Slug() string { return r.slug }

// ShownSlug is the slug people and other systems see: a built-in role's shown
// key. An organization's own role always shows its own slug.
func (r *Role) ShownSlug() string {
	if r.isSystem {
		return rolekey.Shown(r.slug)
	}
	return r.slug
}

// Name returns the role name.
func (r *Role) Name() string { return r.name }

// Description returns the role description.
func (r *Role) Description() string { return r.description }

// IsSystem returns true if this is a system role (immutable).
func (r *Role) IsSystem() bool { return r.isSystem }

// HierarchyLevel returns the hierarchy level.
func (r *Role) HierarchyLevel() int { return r.hierarchyLevel }

// HasFullDataAccess returns true if users with this role can see all data.
func (r *Role) HasFullDataAccess() bool { return r.hasFullDataAccess }

// Permissions returns the list of permission IDs.
func (r *Role) Permissions() []string { return r.permissions }

// CreatedAt returns when the role was created.
func (r *Role) CreatedAt() time.Time { return r.createdAt }

// UpdatedAt returns when the role was last updated.
func (r *Role) UpdatedAt() time.Time { return r.updatedAt }

// CreatedBy returns who created the role.
func (r *Role) CreatedBy() *ID { return r.createdBy }

// IsCustom returns true if this is a tenant-created custom role.
func (r *Role) IsCustom() bool {
	return !r.isSystem && r.tenantID != nil
}

// HasPermission checks if the role has a specific permission.
func (r *Role) HasPermission(permission string) bool {
	return aiperm.Contains(r.permissions, permission)
}

// PermissionCount returns the number of permissions.
func (r *Role) PermissionCount() int {
	return len(r.permissions)
}

// Update methods (only for custom roles)

// Update updates the role's basic info.
func (r *Role) Update(name, description string, hierarchyLevel int, hasFullDataAccess bool) error {
	if r.isSystem {
		return ErrCannotModifySystemRole
	}
	r.name = name
	r.description = description
	r.hierarchyLevel = hierarchyLevel
	r.hasFullDataAccess = hasFullDataAccess
	r.updatedAt = time.Now()
	return nil
}

// SetPermissions replaces the role's permissions.
func (r *Role) SetPermissions(permissions []string) error {
	if r.isSystem {
		return ErrCannotModifySystemRole
	}
	r.permissions = aiperm.CanonicalAll(permissions)
	r.updatedAt = time.Now()
	return nil
}

// AddPermission adds a permission to the role.
func (r *Role) AddPermission(permission string) error {
	if r.isSystem {
		return ErrCannotModifySystemRole
	}
	if r.HasPermission(permission) {
		return nil // Already has permission
	}
	r.permissions = append(r.permissions, aiperm.Canonical(permission))
	r.updatedAt = time.Now()
	return nil
}

// RemovePermission removes a permission from the role.
func (r *Role) RemovePermission(permission string) error {
	if r.isSystem {
		return ErrCannotModifySystemRole
	}
	newPerms := make([]string, 0, len(r.permissions))
	for _, p := range r.permissions {
		if aiperm.Canonical(p) != aiperm.Canonical(permission) {
			newPerms = append(newPerms, p)
		}
	}
	r.permissions = newPerms
	r.updatedAt = time.Now()
	return nil
}

// UserRole represents a role assigned to a user.
type UserRole struct {
	ID         ID
	UserID     ID
	TenantID   ID
	RoleID     ID
	Role       *Role // Populated when fetching with role details
	AssignedAt time.Time
	AssignedBy *ID

	// User details (populated from JOIN when fetching members)
	UserName      string
	UserEmail     string
	UserAvatarURL string
}

// NewUserRole creates a new user role assignment.
func NewUserRole(userID, tenantID, roleID ID, assignedBy *ID) *UserRole {
	return &UserRole{
		ID:         NewID(),
		UserID:     userID,
		TenantID:   tenantID,
		RoleID:     roleID,
		AssignedAt: time.Now(),
		AssignedBy: assignedBy,
	}
}

// Errors
var (
	ErrRoleNotFound           = errors.New("role not found")
	ErrCannotModifySystemRole = errors.New("cannot modify system role")
	ErrCannotDeleteSystemRole = errors.New("cannot delete system role")
	ErrRoleSlugExists         = errors.New("role with this slug already exists")
	ErrRoleInUse              = errors.New("role is assigned to users and cannot be deleted")
	ErrInvalidPermission      = errors.New("invalid permission")
	ErrUserRoleNotFound       = errors.New("user role not found")
	ErrUserRoleExists         = errors.New("user already has this role")
)
