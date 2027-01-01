package mcpoauth

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ConfirmationTTL is how long a request to confirm a write action waits for
// the person to answer.
const ConfirmationTTL = 15 * time.Minute

// MinConfirmationLeft is the least time a waiting request must have left to be
// given out again: less is too short to open the page, read it and answer.
const MinConfirmationLeft = 2 * time.Minute

// ChangeKept is how long a change that was carried out is kept, with the
// values before it.
const ChangeKept = 30 * 24 * time.Hour

// How many changes that wait for an answer one application may ask one person for in one
// organization, over all its connections.
const (
	MaxWaitingConfirmations = 10
	// Those the person did not approve: waiting, denied or expired.
	MaxConfirmationsPerHour = 20
)

// ConfirmationLimitError refuses a confirmation over one of these limits;
// nothing was stored.
type ConfirmationLimitError struct {
	// RetryAt is when the next one may be asked for, when nothing is answered.
	RetryAt time.Time
	// Waiting are the ones the person can still answer, the first to end first.
	Waiting []WaitingConfirmation
	// HourFull: the limit of the hour is reached, not only that of Waiting.
	HourFull bool
}

// WaitingConfirmation is one a person has not answered. URL is where they do.
type WaitingConfirmation struct {
	ID        shared.ID
	URL       string
	ExpiresAt time.Time
}

func (e *ConfirmationLimitError) Error() string { return "too many confirmations were asked for" }

// ConfirmationStatus is the state of a write-action confirmation.
type ConfirmationStatus string

const (
	ConfirmationPending  ConfirmationStatus = "pending"
	ConfirmationApproved ConfirmationStatus = "approved"
	ConfirmationDenied   ConfirmationStatus = "denied"
	ConfirmationUsed     ConfirmationStatus = "used"
)

// Confirmation is a change that waits for the person's press in the console,
// or was answered (docs/specs/agent-press.md).
type Confirmation struct {
	ID       shared.ID
	TenantID shared.ID
	UserID   shared.ID
	// GrantID is the connection that asked.
	GrantID    shared.ID
	Tool       string
	ArgsDigest string
	// Args are the canonical arguments the tool runs with. Items are the
	// records of the change with their values before and after (a JSON
	// array); empty for a tool that names none.
	Args  json.RawMessage
	Items json.RawMessage
	// ViewDigest is the version of what the person is shown.
	ViewDigest string
	Summary    string
	// SummaryCode and SummaryParams are the summary as a stable message code
	// and typed values, which the web words in the reader's language and
	// shows as separate fields; empty on older rows (Summary is shown).
	SummaryCode   string
	SummaryParams map[string]any
	Status        ConfirmationStatus
	CreatedAt     time.Time
	ExpiresAt     time.Time
	// DecidedAt is when the person answered, or when a change that needs no
	// answer started; zero before that.
	DecidedAt time.Time
	// Result is what became of it (a JSON object). A used confirmation
	// without one still runs, or the server stopped in between.
	Result json.RawMessage
	// ClientName is the application that asked (read only).
	ClientName string
}

// ErrConfirmationRequired means that there is nobody to ask.
var ErrConfirmationRequired = errors.New("confirmation required")

// ConfirmationRepository stores confirmations.
type ConfirmationRepository interface {
	// CreateConfirmation stores c with its status: pending, or used for a
	// change that runs at once, which is always stored. For a pending one it
	// returns a *ConfirmationLimitError when the application asked this person
	// for too many (as of c.CreatedAt). When the same connection already waits
	// for the same action (tool and arguments) and shows the same (ViewDigest),
	// nothing is stored: c gets the ID and the times of that one and created is
	// false. When it shows something else, or has less than MinConfirmationLeft
	// left, the earlier one ends and c takes its place.
	CreateConfirmation(ctx context.Context, c *Confirmation) (created bool, err error)
	// GetConfirmation returns the confirmation of the user in the tenant.
	GetConfirmation(ctx context.Context, tenantID, userID, id shared.ID) (*Confirmation, error)
	// ReplaceConfirmationView stores what the change is now (summary, items
	// and digest of c) in place of the version seen, while it still waits.
	ReplaceConfirmationView(ctx context.Context, c *Confirmation, seen string, now time.Time) error
	// DenyConfirmation refuses a pending, unexpired confirmation of the user.
	DenyConfirmation(ctx context.Context, tenantID, userID, id shared.ID, now time.Time) error
	// ClaimConfirmation atomically moves a pending, unexpired confirmation of
	// the user, whose shown version is seen, to used. Whoever gets nil
	// carries it out; everybody else gets ErrNotFound.
	ClaimConfirmation(ctx context.Context, tenantID, userID, id shared.ID, seen string, now time.Time) error
	// SaveConfirmationResult stores what became of a used confirmation, once.
	SaveConfirmationResult(ctx context.Context, tenantID, id shared.ID, result json.RawMessage) error
}
