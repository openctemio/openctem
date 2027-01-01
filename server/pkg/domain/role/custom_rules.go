package role

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
)

// Rules a tenant's custom role must follow.
//
// A user's team role (the built-in roles: the token's role and admin
// flag, RequireTeamAdmin/Owner, IsOwner) is derived only from the system
// role IDs, never from a custom role. These rules keep custom roles from even
// looking like a system role: they cannot take a system slug and cannot rank at
// or above the system admin role. Migration 000245 adds the same rules as
// CHECK constraints on roles.

// AdminHierarchyLevel is the hierarchy level of the system admin role.
const AdminHierarchyLevel = 80

// MaxCustomHierarchyLevel is the highest hierarchy level a custom role may
// have: just below the system admin role.
const MaxCustomHierarchyLevel = AdminHierarchyLevel - 1

// reservedSlugs are the system role slugs, besides the two roles with an old
// and a new key (package rolekey). No custom role may use one.
var reservedSlugs = map[string]bool{
	"owner":  true,
	"admin":  true,
	"member": true,
	"viewer": true,
}

// IsReservedSlug reports whether slug is a system role slug (case-insensitive).
func IsReservedSlug(slug string) bool {
	key := rolekey.Stored(strings.ToLower(strings.TrimSpace(slug)))
	return reservedSlugs[key] || key == rolekey.Remediator || key == rolekey.RemediationLead
}

// IsSystemRoleID reports whether id is one of the system roles.
func IsSystemRoleID(id ID) bool {
	return id == OwnerRoleID || id == AdminRoleID || id == MemberRoleID || id == ViewerRoleID ||
		id == FixerRoleID || id == FixLeadRoleID
}

// serviceAccountRoles are the system roles a service account may be given on
// the Roles API. It is an allow-list: a new system role is refused until it is
// added here. A service account has no team role of its own (its membership
// label gives nothing), so its roles are changed where custom roles are.
var serviceAccountRoles = map[ID]bool{ViewerRoleID: true, FixerRoleID: true}

// IsServiceAccountRoleID reports whether id is a system role a service account
// may be given on the Roles API.
func IsServiceAccountRoleID(id ID) bool { return serviceAccountRoles[id] }

// ValidCustomHierarchyLevel reports whether level is allowed for a custom role.
func ValidCustomHierarchyLevel(level int) bool {
	return level >= 0 && level <= MaxCustomHierarchyLevel
}
