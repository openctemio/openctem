package tenant

// Organization suspension: docs/architecture/organization-suspension.md.
//
// A platform administrator suspends an organization (abuse, non-payment,
// legal hold). While suspended, no credential reaches it: sessions, API
// keys, MCP tokens, sensor keys, SCIM tokens, CI run tokens and inbound
// webhooks are refused, and its scheduled work is skipped. Nothing is
// deleted; lifting the suspension restores everything as it was.

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// OrganizationStatus is the platform-level state of an organization
// (tenants.status).
type OrganizationStatus string

const (
	// OrganizationActive is the normal state.
	OrganizationActive OrganizationStatus = "active"
	// OrganizationSuspended refuses every credential for the organization.
	OrganizationSuspended OrganizationStatus = "suspended"
	// OrganizationPendingDeletion: an owner asked for deletion; refused like
	// a suspended organization until the grace period ends and the purge
	// worker deletes it, or an owner cancels
	// (docs/architecture/organization-deletion.md).
	OrganizationPendingDeletion OrganizationStatus = "pending_deletion"
	// OrganizationPurging: the purge worker claimed the organization and is
	// erasing it. Refused like a suspended organization; a deletion in this
	// state can no longer be canceled.
	OrganizationPurging OrganizationStatus = "purging"
)

// CancelOutcome is the result of canceling a scheduled organization deletion.
type CancelOutcome int

const (
	// Canceled: the organization is active again.
	Canceled CancelOutcome = iota
	// CancelNotPending: no deletion was scheduled.
	CancelNotPending
	// CancelPurgeStarted: the grace ended, the purge was claimed, or the
	// purge already removed the organization.
	CancelPurgeStarted
)

// DeletionGrace is how long a requested organization deletion waits.
const DeletionGrace = 14 * 24 * time.Hour

// IsActive reports whether the organization may be reached. Positive check:
// any value other than active (including one added later) is refused.
func (s OrganizationStatus) IsActive() bool { return s == OrganizationActive }

// CodeOrganizationSuspended is the API error code of a request refused
// because its organization is suspended.
const CodeOrganizationSuspended = "ORGANIZATION_SUSPENDED"

// CodeOrganizationAccessDenied is the API error code of a request by somebody
// who is not an active member of the organization of their session: they left,
// were removed, or their membership is suspended.
const CodeOrganizationAccessDenied = "ORGANIZATION_ACCESS_DENIED"

// MessageOrganizationSuspended is the text members see. It says nothing about
// why: the reason is for platform administrators only. An organization that
// waits for its deletion answers the same, and that is its owners' decision,
// so the text names them first.
const MessageOrganizationSuspended = "This organization is suspended; ask one of its owners, or contact support if you own it"

// ErrOrganizationSuspended is returned when a credential tries to reach a
// suspended organization.
var ErrOrganizationSuspended = fmt.Errorf("%w: organization is suspended", shared.ErrForbidden)

// AccessGate decides whether an organization may be reached at all. Every
// credential path asks it once it knows the organization; nil means yes. An
// error other than ErrOrganizationSuspended (the store is unreachable, the
// organization is gone) must be treated as a refusal: the gate fails closed.
type AccessGate interface {
	CheckAccess(ctx context.Context, tenantID shared.ID) error
}

// Suspension is an organization's platform status with who set it and why.
type Suspension struct {
	Status OrganizationStatus
	At     *time.Time
	// By is the platform administrator who suspended it (nil when that
	// administrator was removed, or for an active organization).
	By     *shared.ID
	Reason string
}

// OrganizationState is an organization's name and platform-level state.
type OrganizationState struct {
	Name   string
	Status OrganizationStatus
}
