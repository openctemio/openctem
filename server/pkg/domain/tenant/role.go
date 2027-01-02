package tenant

import (
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
)

// Role represents a user's role within a tenant.
type Role string

const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
	RoleViewer Role = "viewer"
	// RoleFixer fixes what is assigned to them or their team and sends
	// signals (fix applied, requests); RoleFixLead also assigns and plans
	// tasks. Neither decides anything about a finding.
	RoleFixer   Role = rolekey.Remediator
	RoleFixLead Role = rolekey.RemediationLead
)

// IsValid checks if the role is valid.
func (r Role) IsValid() bool {
	switch r {
	case RoleOwner, RoleAdmin, RoleMember, RoleViewer, RoleFixer, RoleFixLead:
		return true
	}
	return false
}

// String returns the string representation of the role.
func (r Role) String() string {
	return string(r)
}

// CanInvite checks if this role can invite new members.
func (r Role) CanInvite() bool {
	return r == RoleOwner || r == RoleAdmin
}

// CanManageMembers checks if this role can manage (update/remove) members.
func (r Role) CanManageMembers() bool {
	return r == RoleOwner || r == RoleAdmin
}

// CanWrite checks if this role has write permissions.
func (r Role) CanWrite() bool {
	return r == RoleOwner || r == RoleAdmin || r == RoleMember
}

// CanRead checks if this role has read permissions.
func (r Role) CanRead() bool {
	return r.IsValid() // All valid roles can read
}

// CanDelete checks if this role can delete the tenant.
func (r Role) CanDelete() bool {
	return r == RoleOwner
}

// CanManageBilling checks if this role can manage billing.
func (r Role) CanManageBilling() bool {
	return r == RoleOwner
}

// Priority returns the priority of the role (higher = more permissions).
func (r Role) Priority() int {
	switch r {
	case RoleOwner:
		return 6
	case RoleAdmin:
		return 5
	case RoleMember:
		return 4
	case RoleFixLead:
		return 3
	case RoleFixer:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

// CanAssignRole checks if this role can assign the target role to others.
func (r Role) CanAssignRole(target Role) bool {
	// Can only assign roles with lower priority
	// Owners can assign any role except owner
	if r == RoleOwner {
		return target != RoleOwner
	}
	// Admins can assign any role below their own
	if r == RoleAdmin {
		return target == RoleMember || target == RoleViewer || target == RoleFixer || target == RoleFixLead
	}
	return false
}

// InvitableRoles returns the roles that can be assigned when inviting.
// Note: Owner role cannot be assigned via invitation.
var InvitableRoles = []Role{RoleAdmin, RoleMember, RoleFixLead, RoleFixer, RoleViewer}

// ParseRole is the way from text to a Role: it reads either key of a role with
// two (package rolekey). ok is false for a key no built-in role has.
func ParseRole(s string) (Role, bool) {
	r := Role(rolekey.Stored(s))
	return r, r.IsValid()
}

// JITRoles are the roles just-in-time provisioning (SSO, a verified domain, a
// join request) may give someone nobody reviewed: never an administrator, and
// not the fix lead, who assigns work to others.
var JITRoles = []Role{RoleViewer, RoleFixer, RoleMember}

// IsJITRole reports whether role is one of JITRoles.
func IsJITRole(role string) bool {
	r, _ := ParseRole(role)
	return slices.Contains(JITRoles, r)
}
