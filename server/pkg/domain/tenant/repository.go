package tenant

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/emaildomain"
)

// Repository defines the interface for tenant persistence.
type Repository interface {
	// Tenant CRUD
	Create(ctx context.Context, t *Tenant) error
	GetByID(ctx context.Context, id shared.ID) (*Tenant, error)
	GetBySlug(ctx context.Context, slug string) (*Tenant, error)
	// UpdateProfile writes the organization profile (name, slug, description,
	// logo URL). It never touches settings.
	UpdateProfile(ctx context.Context, t *Tenant) error
	// UpdateSettingsSection replaces one top-level settings section with
	// next, only if its stored value still equals expected (expectedPresent
	// false = the key is absent). Returns *SettingsConflictError when another
	// write changed the section first, and shared.ErrNotFound when the tenant
	// does not exist. Other sections are never rewritten.
	UpdateSettingsSection(ctx context.Context, id shared.ID, section string, expected any, expectedPresent bool, next any) error
	Delete(ctx context.Context, id shared.ID) error
	ExistsBySlug(ctx context.Context, slug string) (bool, error)

	// ListActiveTenantIDs returns all active tenant IDs.
	// Used by background jobs that need to process data across all tenants.
	// The platform system tenant (SystemTenantID) is not included.
	ListActiveTenantIDs(ctx context.Context) ([]shared.ID, error)

	// CreateWithOwner atomically creates a tenant and its owner membership in a
	// single transaction (all-or-nothing — no orphan tenant if membership fails).
	CreateWithOwner(ctx context.Context, t *Tenant, membership *Membership) error

	// CreateWithOwnerGuarded is CreateWithOwner with the per-person rules
	// checked inside the same transaction, under a per-person advisory lock,
	// so parallel creations by one person cannot each pass a check made
	// before the write. A zero guard behaves like CreateWithOwner.
	CreateWithOwnerGuarded(ctx context.Context, t *Tenant, membership *Membership, guard CreationGuard) error

	// Membership operations
	CreateMembership(ctx context.Context, membership *Membership) error
	GetMembership(ctx context.Context, userID shared.ID, tenantID shared.ID) (*Membership, error)
	// GetMembershipByID returns a membership of tenantID; another tenant's is ErrNotFound.
	GetMembershipByID(ctx context.Context, tenantID, id shared.ID) (*Membership, error)
	UpdateMembership(ctx context.Context, membership *Membership) error
	// UpdateMembershipStatus persists the lifecycle status change
	// (active ↔ suspended). Used by Suspend/Reactivate service methods.
	UpdateMembershipStatus(ctx context.Context, membership *Membership) error
	// DeleteMembership removes a membership of tenantID.
	DeleteMembership(ctx context.Context, tenantID, id shared.ID) error
	ListMembersByTenant(ctx context.Context, tenantID shared.ID) ([]*Membership, error)
	ListMembersWithUserInfo(ctx context.Context, tenantID shared.ID) ([]*MemberWithUser, error)
	SearchMembersWithUserInfo(ctx context.Context, tenantID shared.ID, filters MemberSearchFilters) (*MemberSearchResult, error)
	ListTenantsByUser(ctx context.Context, userID shared.ID) ([]*TenantWithRole, error)
	CountMembersByTenant(ctx context.Context, tenantID shared.ID) (int64, error)
	GetMemberStats(ctx context.Context, tenantID shared.ID) (*MemberStats, error)
	// GetUserMemberships returns lightweight membership data for JWT tokens.
	// Suspended memberships are filtered out — they cannot mint tokens.
	GetUserMemberships(ctx context.Context, userID shared.ID) ([]UserMembership, error)
	// GetUserSuspendedMemberships returns the SUSPENDED memberships for a
	// user. Used by the login flow so the UI can tell a suspended user
	// "your access to {tenant} is suspended" instead of bouncing them to
	// the create-team onboarding screen with no explanation.
	GetUserSuspendedMemberships(ctx context.Context, userID shared.ID) ([]UserMembership, error)
	// GetUserMembershipsWithStatus returns BOTH active and suspended
	// memberships in a single query. The login flow uses this to avoid
	// the two sequential round trips that GetUserMemberships +
	// GetUserSuspendedMemberships would cost.
	GetUserMembershipsWithStatus(ctx context.Context, userID shared.ID) (*UserMembershipsByStatus, error)
	// GetMemberByEmail retrieves a member by email address within a tenant
	GetMemberByEmail(ctx context.Context, tenantID shared.ID, email string) (*MemberWithUser, error)

	// Invitation operations
	CreateInvitation(ctx context.Context, invitation *Invitation) error
	GetInvitationByToken(ctx context.Context, token string) (*Invitation, error)
	// GetInvitationByID returns an invitation of tenantID; another tenant's is ErrNotFound.
	GetInvitationByID(ctx context.Context, tenantID, id shared.ID) (*Invitation, error)
	UpdateInvitation(ctx context.Context, invitation *Invitation) error
	// DeleteInvitation removes an invitation of tenantID.
	DeleteInvitation(ctx context.Context, tenantID, id shared.ID) error
	ListPendingInvitationsByTenant(ctx context.Context, tenantID shared.ID) ([]*Invitation, error)
	GetPendingInvitationByEmail(ctx context.Context, tenantID shared.ID, email string) (*Invitation, error)
	DeleteExpiredInvitations(ctx context.Context) (int64, error)

	// DeletePendingInvitationsByUserID removes every UNACCEPTED
	// invitation matching the user's email in the given tenant.
	// Used when removing a member to ensure they can't rejoin via
	// a stale token still sitting in their inbox. Looks up the
	// user's email via JOIN so the caller doesn't need to fetch it
	// first. Email matching is case-insensitive. Returns the number
	// of rows deleted (0 is not an error).
	DeletePendingInvitationsByUserID(ctx context.Context, tenantID, userID shared.ID) (int64, error)

	// AcceptInvitationTx atomically updates the invitation and creates the membership in a single transaction.
	// This ensures data consistency - either both operations succeed or neither does.
	AcceptInvitationTx(ctx context.Context, invitation *Invitation, membership *Membership) error
}

// TenantWithRole represents a tenant with the user's role in it.
type TenantWithRole struct {
	Tenant   *Tenant
	Role     Role
	JoinedAt time.Time
	// The caller's own membership, for the organization switcher.
	MemberStatus    MemberStatus
	Kind            MemberKind
	HomeTenantID    *shared.ID
	HomeDomain      string
	ExpiresAt       *time.Time
	SuspendedReason string
	// OrganizationSuspended: a platform administrator suspended the
	// organization itself (tenants.status = suspended), whatever the
	// membership. Display only: the API refuses its credentials whatever
	// this says. An organization being deleted is not marked here; see
	// DeletionDueAt.
	OrganizationSuspended bool
	// DeletionDueAt is when an organization that waits for its deletion is
	// deleted (nil: no deletion waits).
	DeletionDueAt *time.Time
}

// Blocked reasons of the organization switcher (RFC-058).
const (
	BlockedSuspended               = "suspended"
	BlockedPersonalAccountsBlocked = "personal_accounts_blocked"
)

// BlockedReason says why the user cannot open this organization now ("" when
// they can): the membership is suspended (with its reason when one is
// recorded: expired, home_access_ended, ...), or the organization blocks
// personal accounts and this is one.
func (t *TenantWithRole) BlockedReason() string {
	if t.MemberStatus == MemberStatusSuspended {
		if t.SuspendedReason != "" {
			return t.SuspendedReason
		}
		return BlockedSuspended
	}
	if t.Tenant != nil && t.Kind == MemberKindExternal && t.HomeTenantID == nil && emaildomain.IsConsumer(t.HomeDomain) &&
		t.Tenant.TypedSettings().Security.PersonalAccounts.Effective() == PersonalAccountsBlocked {
		return BlockedPersonalAccountsBlocked
	}
	return ""
}

// MemberInfo represents a membership with user info.
// Note: User info should be fetched from the local users table by the service layer.
type MemberInfo struct {
	Membership *Membership
	UserID     shared.ID // Local user ID
	Email      string    // From local users table
	Name       string    // From local users table
	AvatarURL  string    // From local users table
}

// MemberWithUser represents a membership joined with user details.
type MemberWithUser struct {
	// Membership fields
	ID        shared.ID
	UserID    shared.ID
	Role      Role
	InvitedBy *shared.ID
	JoinedAt  time.Time
	// User fields
	Email       string
	Name        string
	AvatarURL   string
	Status      string // active, pending, inactive
	LastLoginAt *time.Time
	// MFAStatus is the user's second-factor state: "enabled", "disabled", or
	// "idp" for accounts that sign in through an identity provider (which
	// owns the second factor). Filled by SearchMembersWithUserInfo only.
	MFAStatus string
	// PendingSetup: an administrator-created local account whose owner has not
	// set a password or signed in yet.
	PendingSetup bool
	// External members (RFC-058). HomeTenantName is the name of the
	// organization that manages the address, shown to the host (the only
	// thing it learns about the home organization). Filled by
	// SearchMembersWithUserInfo only.
	Kind            MemberKind
	HomeDomain      string
	HomeTenantName  string
	ExpiresAt       *time.Time
	SuspendedReason string
	// DomainLapsed: the member's email domain was verified for SSO by this
	// organization and its DNS proof lapsed (RFC-058): nobody vouches for
	// the address any more.
	DomainLapsed bool
	// ServiceAccount: the member is an organization-owned service account
	// (users.kind = 'service'), not a person. Filled by
	// SearchMembersWithUserInfo only.
	ServiceAccount bool
}

// MemberStats contains statistics about tenant members.
type MemberStats struct {
	TotalMembers  int `json:"total_members"`
	ActiveMembers int `json:"active_members"`
	// SuspendedMembers are disabled members (access cut, reversible).
	SuspendedMembers int `json:"suspended_members"`
	// OffboardedMembers are tombstones of members who left. They are not
	// counted in TotalMembers.
	OffboardedMembers int            `json:"offboarded_members"`
	PendingInvites    int            `json:"pending_invites"`
	RoleCounts        map[string]int `json:"role_counts"`
}

// MaxMemberSearchLimit is the most members one search returns: pickers of the
// whole set, and the people who hold a role.
const MaxMemberSearchLimit = 500

// MemberSearchFilters defines filters for searching members.
type MemberSearchFilters struct {
	Search string // Search by name or email (case-insensitive)
	// SearchNameOnly restricts Search to the member's name. Set for callers
	// who may not see member emails, so a search cannot confirm an address.
	SearchNameOnly bool
	Limit          int // Maximum number of results (0 = no limit)
	Offset         int // Offset for pagination
	// Status filters by membership status: "active", "suspended",
	// "offboarded", or "all". Empty lists active and suspended members (not
	// the offboarded tombstones).
	Status string
	// Role filters on the effective system role (owner, admin, member,
	// viewer); empty = any.
	Role string
	// Kind filters on internal or external members (RFC-058); empty = any.
	Kind string
	// Account filters on who the member is: MemberAccountPerson (people) or
	// MemberAccountService (service accounts); empty = both. The member
	// directory lists people; service accounts have their own page.
	Account string
	// UserIDs restricts the list to these users (still only members of the
	// tenant being listed). The people chip resolves the ids on the screen
	// with it instead of paging the whole directory. Empty = any.
	UserIDs []string
	// TwoFactor lists only the people who have to set up two-factor
	// (MemberTwoFactorToDo) under TwoFactorRule. TwoFactorProviderProof asks
	// as if the organization's provider must prove it; nil = as stored.
	TwoFactor              string
	TwoFactorRule          string
	TwoFactorProviderProof *bool
	// Among restricts the list to these users, and to nobody when it is
	// empty; nil = any. The service fills it for TwoFactor.
	Among []string
}

// Member status filter values for MemberSearchFilters.Status.
const (
	MemberFilterAll = "all"
)

// Account filter values for MemberSearchFilters.Account (users.kind).
const (
	MemberAccountPerson  = "person"
	MemberAccountService = "service"
)

// MemberSearchResult contains the search results and total count.
type MemberSearchResult struct {
	Members []*MemberWithUser
	Total   int // Total matching members (before limit)
}

// UserMembership is a lightweight struct for JWT token generation.
// Contains only the essential data needed for authorization.
type UserMembership struct {
	TenantID   string // Tenant UUID
	TenantSlug string // Tenant slug for URL-friendly access
	TenantName string // Tenant display name
	Role       string // Role in tenant (owner, admin, member, viewer)
	// OrganizationSuspended: the organization itself is suspended by a
	// platform administrator (set by GetUserMembershipsWithStatus).
	OrganizationSuspended bool
	// DeletionDueAt: an owner scheduled the organization's deletion; it is
	// deleted at this time unless an owner cancels.
	DeletionDueAt *time.Time
}

// UserMembershipsByStatus partitions a user's memberships by lifecycle
// status. Returned by GetUserMembershipsWithStatus so the login flow
// can fetch both lists in a single query.
type UserMembershipsByStatus struct {
	Active    []UserMembership
	Suspended []UserMembership
}

// SystemTenantID is the platform system tenant seeded by migration 000058. It
// owns system scan profiles and scan workflows; it has no members, assets
// or findings, and it is not a customer tenant. shared.ID treats this all-zero
// UUID as empty, so per-tenant services reject it — background sweeps must
// never iterate it.
const SystemTenantID = "00000000-0000-0000-0000-000000000000"

// CreationGuard is the per-person rule a self-service organization creation
// is checked against inside its transaction (CreateWithOwnerGuarded).
type CreationGuard struct {
	// MaxOwned caps the organizations the person actively owns; nil means no
	// cap. The creation is refused with *limits.ErrLimitReached (orgs_per_user).
	MaxOwned *int
	// RequireNoTeams refuses the creation when the person already belongs to
	// an organization (the first-team path): ErrAlreadyHasTeams.
	RequireNoTeams bool
}

// Active reports whether the guard checks anything.
func (g CreationGuard) Active() bool { return g.MaxOwned != nil || g.RequireNoTeams }

// ErrAlreadyHasTeams: the first-team path was used by a person who already
// belongs to an organization.
var ErrAlreadyHasTeams = fmt.Errorf("%w: user already has teams, use regular create team API", shared.ErrValidation)
