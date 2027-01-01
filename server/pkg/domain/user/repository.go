package user

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Filter represents criteria for filtering users.
type Filter struct {
	Email    *string
	Status   *Status
	Statuses []Status
}

// WithEmail sets the email filter.
func (f Filter) WithEmail(email string) Filter {
	f.Email = &email
	return f
}

// WithStatus sets a single status filter.
func (f Filter) WithStatus(status Status) Filter {
	f.Status = &status
	return f
}

// WithStatuses sets multiple status filters.
func (f Filter) WithStatuses(statuses ...Status) Filter {
	f.Statuses = statuses
	return f
}

// Repository defines the interface for user persistence.
type Repository interface {
	// CRUD operations
	Create(ctx context.Context, user *User) error
	GetByID(ctx context.Context, id shared.ID) (*User, error)
	GetByKeycloakID(ctx context.Context, keycloakID string) (*User, error)
	GetByEmail(ctx context.Context, email string) (*User, error)
	Update(ctx context.Context, user *User) error
	Delete(ctx context.Context, id shared.ID) error

	// Existence checks
	ExistsByEmail(ctx context.Context, email string) (bool, error)
	ExistsByKeycloakID(ctx context.Context, keycloakID string) (bool, error)

	// Upsert for Keycloak sync - creates or updates user, returns the user
	UpsertFromKeycloak(ctx context.Context, keycloakID, email, name string) (*User, error)

	// Batch operations
	GetByIDs(ctx context.Context, ids []shared.ID) ([]*User, error)

	// Count
	Count(ctx context.Context, filter Filter) (int64, error)

	// Local auth operations
	// GetByEmailForAuth retrieves a local user by email for authentication.
	GetByEmailForAuth(ctx context.Context, email string) (*User, error)

	// GetByEmailVerificationToken retrieves a user by email verification token.
	GetByEmailVerificationToken(ctx context.Context, token string) (*User, error)

	// GetByPasswordResetToken retrieves a user by password reset token.
	GetByPasswordResetToken(ctx context.Context, token string) (*User, error)

	// ConsumePasswordResetToken spends the reset link of user id whose stored
	// (hashed) token is tokenHash and not expired, handed over or sent by
	// e-mail, and ends the account's other reset links, in one conditional
	// UPDATE; it reports whether it did. Of two requests that present the same
	// link at once, exactly one gets true.
	ConsumePasswordResetToken(ctx context.Context, id shared.ID, tokenHash string) (bool, error)

	// ClaimMailResetLink stores the (hashed) token of a reset link about to be
	// sent by e-mail and reports whether it did: not while a link sent after
	// unlessSentAfter is still valid. A zero unlessSentAfter always stores.
	ClaimMailResetLink(ctx context.Context, id shared.ID, tokenHash string, expiresAt, unlessSentAfter time.Time) (bool, error)

	// ReleaseMailResetLink withdraws a mailed link that could not be sent.
	ReleaseMailResetLink(ctx context.Context, tokenHash string) error

	// Credential fields are written by these targeted, atomic updates only;
	// Update never writes them. A whole-row Update from an older snapshot
	// could otherwise lose concurrent failed-attempt increments or put back
	// an old password hash (settings audit A-M5).

	// RecordFailedLogin ages the older failures (AgedFailures), adds this one
	// and locks the account by the backed-off rule of LockoutAfter, in one
	// statement on the database's clock. A try during a lock runs the same
	// statement and changes none of that. It returns the lock expiry (nil
	// when the account is not locked).
	RecordFailedLogin(ctx context.Context, id shared.ID, f FailedLogin) (*time.Time, error)
	// RecordSuccessfulLogin clears the failed attempts and the lock and sets
	// last_login_at.
	RecordSuccessfulLogin(ctx context.Context, id shared.ID) error
	// UpdatePasswordHash sets the password hash and clears the failed-sign-in
	// count and lock.
	UpdatePasswordHash(ctx context.Context, id shared.ID, hash string) error

	// UpdateProfile writes the person-edited profile fields (name, phone,
	// avatar URL) only, and UpdatePreferences writes the preferences only.
	// A profile or preferences save from an older snapshot must not put back
	// the reset or verification token, the verified flag, the sign-in
	// provider or the e-mail that another request changed meanwhile.
	UpdateProfile(ctx context.Context, u *User) error
	UpdatePreferences(ctx context.Context, u *User) error
}
