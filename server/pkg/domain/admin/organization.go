package admin

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Organization is the platform admin's cross-tenant view of one tenant
// (RFC-022 Phase 2): identity, size and SSO posture, without tenant data.
type Organization struct {
	ID          shared.ID
	Name        string
	Slug        string
	Description string
	CreatedAt   time.Time
	// ActiveMembers counts memberships that are not suspended.
	ActiveMembers int
	// LastMemberSignInAt is the latest sign-in of any active member (nil:
	// none signed in yet). Sign-in times are kept per account, not per
	// organization, so a member's sign-in for another organization counts.
	LastMemberSignInAt *time.Time
	OwnerEmails        []string
	// SSO posture.
	SAMLEnabled             bool
	ActiveIdentityProviders int
	VerifiedDomains         int
	SSOEnforced             bool
	// LimitsApply: at least one limit or feature deny is set for the
	// organization (by the operator or a source).
	LimitsApply bool
	// Status is the platform status (tenants.status: active or suspended),
	// with when and why it was suspended (docs/architecture/organization-suspension.md).
	Status          string
	SuspendedAt     *time.Time
	SuspendedReason string
	// DeletionDueAt: an owner scheduled the deletion; the purge worker
	// deletes the organization at this time unless an owner cancels.
	DeletionDueAt *time.Time
	// OwnerInvitation is the organization's newest ownership invitation
	// (docs/architecture/organization-ownership-invitations.md), nil when
	// it never had one.
	OwnerInvitation *OwnerInvitationSummary
}

// OwnerInvitationSummary is an ownership invitation as the console shows it.
type OwnerInvitationSummary struct {
	// Status: pending, expired (pending past its expiry), accepted,
	// declined or canceled.
	Status       string
	InviteeEmail string
	SendCount    int
	ExpiresAt    time.Time
	// LastSentAt is nil when the invitee was never emailed (the
	// installation cannot send email).
	LastSentAt  *time.Time
	CreatedAt   time.Time
	RespondedAt *time.Time
}

// Owner filter values for OrganizationFilter.Owner.
const (
	OrganizationOwnerNone    = "none"
	OrganizationOwnerPresent = "present"
)

// OrganizationFilter narrows the organization list.
type OrganizationFilter struct {
	// Search matches name or slug, case-insensitively.
	Search string
	// Owner is OrganizationOwnerNone (no active owner), OrganizationOwnerPresent
	// or empty (any).
	Owner string
	// IncludeSystem lists the platform system tenant too. It is internal
	// (seeded data, no members): left out of the list unless asked for.
	IncludeSystem bool
	// Status, when set, keeps organizations in that platform status.
	Status string
	Limit  int
	Offset int
	// AIRefused keeps the organizations with a live automation whose owner
	// may not ask the AI.
	AIRefused bool
}

// OrganizationReader is a platform-level (cross-tenant) read model. It exists
// only for the admin console and must never be reachable from tenant routes.
type OrganizationReader interface {
	ListOrganizations(ctx context.Context, f OrganizationFilter) ([]*Organization, int, error)
	// GetOrganization returns shared.ErrNotFound when the tenant does not exist.
	GetOrganization(ctx context.Context, id shared.ID) (*Organization, error)
	// CountUsableOwners counts the owners who can act: an active membership
	// of an account that is active and not erased.
	CountUsableOwners(ctx context.Context, id shared.ID) (int, error)
}
