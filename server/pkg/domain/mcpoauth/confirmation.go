package mcpoauth

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ConfirmationTTL is how long a request to confirm a write action waits for
// the person to answer.
const ConfirmationTTL = 15 * time.Minute

// ConfirmationUseTTL is how long the application has to use a confirmation,
// counted from the moment the person gave it.
const ConfirmationUseTTL = 5 * time.Minute

// ConfirmationStatus is the state of a write-action confirmation.
type ConfirmationStatus string

const (
	ConfirmationPending  ConfirmationStatus = "pending"
	ConfirmationApproved ConfirmationStatus = "approved"
	ConfirmationDenied   ConfirmationStatus = "denied"
	ConfirmationUsed     ConfirmationStatus = "used"
)

// Confirmation is a write action waiting for (or given) the person's
// approval in the web UI (RFC-062 §10).
type Confirmation struct {
	ID         shared.ID
	TenantID   shared.ID
	GrantID    shared.ID
	UserID     shared.ID
	Tool       string
	ArgsDigest string
	Summary    string
	// SummaryCode and SummaryParams are the summary as a stable message code
	// and typed values, which the web words in the reader's language and
	// shows as separate fields; empty on older rows (Summary is shown).
	SummaryCode   string
	SummaryParams map[string]any
	Status        ConfirmationStatus
	CreatedAt     time.Time
	ExpiresAt     time.Time
	// ClientName is the application that asked (read only).
	ClientName string
}

// ErrConfirmationRequired means the action has no usable confirmation:
// none given, not approved yet, denied, expired, used, or for another
// connection, tool or set of arguments.
var ErrConfirmationRequired = errors.New("confirmation required")

// ConfirmationRepository stores confirmations.
type ConfirmationRepository interface {
	CreateConfirmation(ctx context.Context, c *Confirmation) error
	// GetConfirmation returns the confirmation of the user in the tenant.
	GetConfirmation(ctx context.Context, tenantID, userID, id shared.ID) (*Confirmation, error)
	// DecideConfirmation moves a pending, unexpired confirmation of the user
	// to approved or denied. An approval moves the expiry to
	// now + ConfirmationUseTTL; a refusal leaves it.
	DecideConfirmation(ctx context.Context, tenantID, userID, id shared.ID, approve bool, now time.Time) error
	// UseConfirmation atomically moves an approved, unexpired confirmation
	// matching grant, tool and digest to used; anything else is
	// ErrConfirmationRequired.
	UseConfirmation(ctx context.Context, tenantID, grantID, id shared.ID, tool, digest string, now time.Time) error
}
