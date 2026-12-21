package admin

// Promoting an existing account to platform administrator
// (docs/architecture/admin-promotion.md).

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// PromotionTTL is how long a promotion waits for the account to accept.
const PromotionTTL = 72 * time.Hour

// PromotionStatus is the state of a promotion.
type PromotionStatus string

// Promotion states (admin_promotions.status).
const (
	PromotionPending  PromotionStatus = "pending"
	PromotionAccepted PromotionStatus = "accepted"
	PromotionDeclined PromotionStatus = "declined"
	PromotionCanceled PromotionStatus = "canceled"
	PromotionExpired  PromotionStatus = "expired"
)

// Promotion is a request that an existing account become a platform
// administrator. Only the SHA-256 of its link token is kept.
type Promotion struct {
	ID          shared.ID
	UserID      shared.ID
	Email       string
	Role        AdminRole
	TokenHash   string
	Reason      string
	RequestedBy *shared.ID
	// RequestedByEmail is filled by reads that join the requester.
	RequestedByEmail string
	Status           PromotionStatus
	AdminID          *shared.ID
	LinkedAt         *time.Time
	CreatedAt        time.Time
	ExpiresAt        time.Time
	DecidedAt        *time.Time
}

// PromotionRepository stores promotions. The account side (accept, decline)
// changes only status and decided_at, the columns the app database role may
// write; creating, canceling and linking the administrator are the console's.
type PromotionRepository interface {
	// Create stores a pending promotion. A second pending promotion for the
	// same account is ErrPromotionPending.
	Create(ctx context.Context, p *Promotion) error
	// GetPendingForUser returns the account's pending, unexpired promotion
	// (ErrPromotionNotFound when none).
	GetPendingForUser(ctx context.Context, userID shared.ID, now time.Time) (*Promotion, error)
	// PendingExpiryForUser returns when the account's pending, unexpired
	// promotion ends (nil when none): all the app's notice needs.
	PendingExpiryForUser(ctx context.Context, userID shared.ID, now time.Time) (*time.Time, error)
	// GetPendingByToken returns the pending, unexpired promotion with this
	// token hash that belongs to userID (ErrPromotionNotFound otherwise).
	GetPendingByToken(ctx context.Context, tokenHash string, userID shared.ID, now time.Time) (*Promotion, error)
	// ListPending lists the pending, unexpired promotions, newest first.
	ListPending(ctx context.Context, now time.Time) ([]*Promotion, error)
	// Decide moves a pending, unexpired promotion to status (canceled) in one
	// conditional statement; ErrPromotionNotFound when it is no longer open.
	Decide(ctx context.Context, id shared.ID, status PromotionStatus, now time.Time) (*Promotion, error)
	// DecideByToken is Decide for the account: the row must carry tokenHash
	// and belong to userID (accepted or declined).
	DecideByToken(ctx context.Context, tokenHash string, userID shared.ID, status PromotionStatus, now time.Time) (*Promotion, error)
	// ExpireDue marks every pending promotion past its expiry as expired and
	// returns them.
	ExpireDue(ctx context.Context, now time.Time) ([]*Promotion, error)
	// ListAcceptedUnlinked lists accepted promotions the console has not
	// turned into an administrator yet; userID nil lists all of them.
	ListAcceptedUnlinked(ctx context.Context, userID *shared.ID) ([]*Promotion, error)
	// ClaimLink marks an accepted, unlinked promotion as being linked; false
	// when another process claimed it first.
	ClaimLink(ctx context.Context, id shared.ID, now time.Time) (bool, error)
	// ReleaseLink undoes ClaimLink after the administrator could not be
	// created, so a later sign-in tries again.
	ReleaseLink(ctx context.Context, id shared.ID) error
	// SetAdmin records the administrator a linked promotion created.
	SetAdmin(ctx context.Context, id, adminID shared.ID) error
	// IsPromoted reports whether an accepted promotion points at adminID.
	IsPromoted(ctx context.Context, adminID shared.ID) (bool, error)
}

// Promotion errors. The messages are what the console shows.
var (
	ErrPromotionNotFound = fmt.Errorf("%w: promotion not found", shared.ErrNotFound)
	ErrPromotionPending  = fmt.Errorf("%w: this account already has a promotion waiting to be accepted", shared.ErrConflict)
	// ErrPromotionNoAccount: no account has this email.
	ErrPromotionNoAccount = fmt.Errorf("%w: no account has this email. Create a new administrator instead", shared.ErrValidation)
	// ErrPromotionAccountInactive: the account cannot sign in.
	ErrPromotionAccountInactive = fmt.Errorf("%w: this account is suspended or cannot sign in", shared.ErrValidation)
	// ErrPromotionEmailUnverified: the address was never confirmed.
	ErrPromotionEmailUnverified = fmt.Errorf("%w: this account has not confirmed its email yet. Ask them to confirm it first", shared.ErrValidation)
	// ErrPromotionNeedsTwoStep: the account has no authenticator app.
	ErrPromotionNeedsTwoStep = fmt.Errorf("%w: this account has no two-step sign-in. Ask them to turn on 2FA in their account first", shared.ErrValidation)
	// ErrPromotionBreakGlass: emergency accounts are always new, dedicated
	// local accounts.
	ErrPromotionBreakGlass = fmt.Errorf("%w: an emergency access account cannot be an existing account. Create a new administrator instead", shared.ErrValidation)
	// ErrPromotionNeedsEmail: the link must reach the account's inbox.
	ErrPromotionNeedsEmail = fmt.Errorf("%w: promoting an account needs platform email. Set up email, or create a new administrator", shared.ErrValidation)
	// ErrPromotionReasonRequired: every promotion carries a reason.
	ErrPromotionReasonRequired = fmt.Errorf("%w: a reason is required", shared.ErrValidation)
	// ErrPromotionAccountCodeRequired: the first console enrolment of a
	// promoted administrator also needs a code from the account's own
	// authenticator.
	ErrPromotionAccountCodeRequired = fmt.Errorf("%w: enter a code from the authenticator app of your account as well", shared.ErrValidation)
)
