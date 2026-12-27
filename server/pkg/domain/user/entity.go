// Package user provides the user domain model.
package user

import (
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Status represents the user account status.
type Status string

const (
	StatusActive    Status = "active"
	StatusInactive  Status = "inactive"
	StatusSuspended Status = "suspended"
)

// IsValid checks if the status is valid.
func (s Status) IsValid() bool {
	switch s {
	case StatusActive, StatusInactive, StatusSuspended:
		return true
	}
	return false
}

// String returns the string representation of the status.
func (s Status) String() string {
	return string(s)
}

// Preferences represents user preferences stored as JSONB.
type Preferences struct {
	Theme         string `json:"theme,omitempty"`         // "light", "dark", "system"
	Language      string `json:"language,omitempty"`      // "en", "vi"
	Notifications bool   `json:"notifications,omitempty"` // Enable notifications
	// FindingsIncludeInformational is the member's own choice for the
	// findings work views: nil = the organization's default.
	FindingsIncludeInformational *bool `json:"findings_include_informational,omitempty"`
}

// Values of the findings_informational preference in the API.
const (
	FindingsInformationalDefault = "default"
	FindingsInformationalInclude = "include"
	FindingsInformationalExclude = "exclude"
)

// FindingsInformational returns the work-view choice as its API value.
func (p Preferences) FindingsInformational() string {
	switch {
	case p.FindingsIncludeInformational == nil:
		return FindingsInformationalDefault
	case *p.FindingsIncludeInformational:
		return FindingsInformationalInclude
	default:
		return FindingsInformationalExclude
	}
}

// WithFindingsInformational returns p with the work-view choice set from its
// API value (default, include or exclude; anything else is default).
func (p Preferences) WithFindingsInformational(v string) Preferences {
	switch v {
	case FindingsInformationalInclude:
		b := true
		p.FindingsIncludeInformational = &b
	case FindingsInformationalExclude:
		b := false
		p.FindingsIncludeInformational = &b
	default:
		p.FindingsIncludeInformational = nil
	}
	return p
}

// AuthProvider represents the authentication provider for a user.
type AuthProvider string

const (
	// AuthProviderLocal indicates local email/password authentication.
	AuthProviderLocal AuthProvider = "local"
	// AuthProviderOIDC indicates external OIDC authentication (Keycloak).
	AuthProviderOIDC AuthProvider = "oidc"
	// AuthProviderGoogle indicates Google OAuth authentication.
	AuthProviderGoogle AuthProvider = "google"
	// AuthProviderGitHub indicates GitHub OAuth authentication.
	AuthProviderGitHub AuthProvider = "github"
	// AuthProviderMicrosoft indicates Microsoft/EntraID OAuth authentication.
	AuthProviderMicrosoft AuthProvider = "microsoft"
)

// IsValid checks if the auth provider is valid.
func (p AuthProvider) IsValid() bool {
	switch p {
	case AuthProviderLocal, AuthProviderOIDC, AuthProviderGoogle, AuthProviderGitHub, AuthProviderMicrosoft:
		return true
	}
	return false
}

// IsOAuth returns true if the auth provider is an OAuth provider.
func (p AuthProvider) IsOAuth() bool {
	switch p {
	case AuthProviderGoogle, AuthProviderGitHub, AuthProviderMicrosoft:
		return true
	}
	return false
}

// IsFederated returns true for any external identity provider — the named
// OAuth providers (IsOAuth) plus generic OIDC/Okta. Broader than IsOAuth.
func (p AuthProvider) IsFederated() bool {
	return p.IsOAuth() || p == AuthProviderOIDC
}

// String returns the string representation of the auth provider.
func (p AuthProvider) String() string {
	return string(p)
}

// User represents a user entity in the domain.
type User struct {
	id          shared.ID
	keycloakID  *string // Nullable for local auth users
	email       string
	name        string
	avatarURL   string
	phone       string
	status      Status
	preferences Preferences
	lastLoginAt *time.Time
	createdAt   time.Time
	updatedAt   time.Time

	// Local auth fields
	authProvider               AuthProvider // "local" or "oidc"
	passwordHash               *string      // Nullable - only for local auth
	emailVerified              bool
	emailVerificationToken     *string
	emailVerificationExpiresAt *time.Time
	passwordResetToken         *string
	passwordResetExpiresAt     *time.Time
	failedLoginAttempts        int
	lockedUntil                *time.Time
	lastFailedLoginAt          *time.Time
}

// NormalizeEmail is the one spelling of an address an account is stored and
// found under: trimmed and lower-cased. Addresses differing only in case name
// the same mailbox here (users.email is unique on lower(email)), so every
// constructor and UpdateEmail store it this way and lookups compare on it.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// NewFromKeycloak creates a new User from Keycloak claims.
func NewFromKeycloak(keycloakID, email, name string) (*User, error) {
	email = NormalizeEmail(email)
	if keycloakID == "" {
		return nil, fmt.Errorf("%w: keycloakID is required", shared.ErrValidation)
	}
	if email == "" {
		return nil, fmt.Errorf("%w: email is required", shared.ErrValidation)
	}

	now := time.Now().UTC()
	return &User{
		id:            shared.NewID(),
		keycloakID:    &keycloakID,
		email:         email,
		name:          name,
		status:        StatusActive,
		preferences:   Preferences{},
		lastLoginAt:   &now,
		createdAt:     now,
		updatedAt:     now,
		authProvider:  AuthProviderOIDC,
		emailVerified: true, // Keycloak handles email verification
	}, nil
}

// New creates a new User without Keycloak (for future standalone auth).
// Deprecated: Use NewLocalUser for local authentication.
func New(email, name string) (*User, error) {
	email = NormalizeEmail(email)
	if email == "" {
		return nil, fmt.Errorf("%w: email is required", shared.ErrValidation)
	}

	now := time.Now().UTC()
	return &User{
		id:           shared.NewID(),
		keycloakID:   nil,
		email:        email,
		name:         name,
		status:       StatusActive,
		preferences:  Preferences{},
		createdAt:    now,
		updatedAt:    now,
		authProvider: AuthProviderLocal,
	}, nil
}

// NewLocalUser creates a new local user with email/password authentication.
func NewLocalUser(email, name, passwordHash string) (*User, error) {
	email = NormalizeEmail(email)
	if email == "" {
		return nil, fmt.Errorf("%w: email is required", shared.ErrValidation)
	}
	if passwordHash == "" {
		return nil, fmt.Errorf("%w: password hash is required", shared.ErrValidation)
	}

	now := time.Now().UTC()
	return &User{
		id:            shared.NewID(),
		keycloakID:    nil,
		email:         email,
		name:          name,
		status:        StatusActive,
		preferences:   Preferences{},
		createdAt:     now,
		updatedAt:     now,
		authProvider:  AuthProviderLocal,
		passwordHash:  &passwordHash,
		emailVerified: false, // Requires email verification
	}, nil
}

// NewProvisionedLocalUser creates a local account that an administrator set up
// for someone else: no password yet (the user sets it through a one-time link)
// and the email marked verified on the administrator's word. Until the
// password is set the account cannot sign in with a password.
func NewProvisionedLocalUser(email, name string) (*User, error) {
	email = NormalizeEmail(email)
	if email == "" {
		return nil, fmt.Errorf("%w: email is required", shared.ErrValidation)
	}
	now := time.Now().UTC()
	return &User{
		id:            shared.NewID(),
		email:         email,
		name:          name,
		status:        StatusActive,
		preferences:   Preferences{},
		createdAt:     now,
		updatedAt:     now,
		authProvider:  AuthProviderLocal,
		emailVerified: true,
	}, nil
}

// NewLocalUserWithID creates a new local user with a specific ID (for syncing from JWT tokens).
// This is used when the user ID already exists in the JWT but not in the database.
func NewLocalUserWithID(id shared.ID, email, name string) (*User, error) {
	email = NormalizeEmail(email)
	if email == "" {
		return nil, fmt.Errorf("%w: email is required", shared.ErrValidation)
	}

	now := time.Now().UTC()
	return &User{
		id:            id,
		keycloakID:    nil,
		email:         email,
		name:          name,
		status:        StatusActive,
		preferences:   Preferences{},
		lastLoginAt:   &now,
		createdAt:     now,
		updatedAt:     now,
		authProvider:  AuthProviderLocal,
		emailVerified: true, // Trust the JWT
	}, nil
}

// NewOAuthUser creates a new user from OAuth provider (Google, GitHub, Microsoft).
func NewOAuthUser(email, name, avatarURL string, provider AuthProvider) (*User, error) {
	email = NormalizeEmail(email)
	if email == "" {
		return nil, fmt.Errorf("%w: email is required", shared.ErrValidation)
	}
	if !provider.IsOAuth() {
		return nil, fmt.Errorf("%w: invalid OAuth provider: %s", shared.ErrValidation, provider)
	}

	now := time.Now().UTC()
	return &User{
		id:            shared.NewID(),
		keycloakID:    nil,
		email:         email,
		name:          name,
		avatarURL:     SanitizeAvatarURL(avatarURL),
		status:        StatusActive,
		preferences:   Preferences{},
		lastLoginAt:   &now,
		createdAt:     now,
		updatedAt:     now,
		authProvider:  provider,
		emailVerified: true, // OAuth providers verify email
	}, nil
}

// NewFederatedUser creates a user authenticated by any external identity
// provider — the OAuth social providers OR generic OIDC/Okta. NewOAuthUser
// rejects AuthProviderOIDC (its IsOAuth check excludes it), which made the SSO
// account-creation path fail for Okta and generic-OIDC IdPs (mapAuthProvider
// maps both to AuthProviderOIDC). The SSO create path must use this instead.
func NewFederatedUser(email, name, avatarURL string, provider AuthProvider) (*User, error) {
	email = NormalizeEmail(email)
	if email == "" {
		return nil, fmt.Errorf("%w: email is required", shared.ErrValidation)
	}
	if !provider.IsFederated() {
		return nil, fmt.Errorf("%w: invalid federated provider: %s", shared.ErrValidation, provider)
	}

	now := time.Now().UTC()
	return &User{
		id:            shared.NewID(),
		keycloakID:    nil,
		email:         email,
		name:          name,
		avatarURL:     SanitizeAvatarURL(avatarURL),
		status:        StatusActive,
		preferences:   Preferences{},
		lastLoginAt:   &now,
		createdAt:     now,
		updatedAt:     now,
		authProvider:  provider,
		emailVerified: true, // the IdP verified the email
	}, nil
}

// Reconstitute recreates a User from persistence.
func Reconstitute(
	id shared.ID,
	keycloakID *string,
	email, name, avatarURL, phone string,
	status Status,
	preferences Preferences,
	lastLoginAt *time.Time,
	createdAt, updatedAt time.Time,
	// Auth fields
	authProvider AuthProvider,
	passwordHash *string,
	emailVerified bool,
	emailVerificationToken *string,
	emailVerificationExpiresAt *time.Time,
	passwordResetToken *string,
	passwordResetExpiresAt *time.Time,
	failedLoginAttempts int,
	lockedUntil *time.Time,
) *User {
	return &User{
		id:                         id,
		keycloakID:                 keycloakID,
		email:                      email,
		name:                       name,
		avatarURL:                  avatarURL,
		phone:                      phone,
		status:                     status,
		preferences:                preferences,
		lastLoginAt:                lastLoginAt,
		createdAt:                  createdAt,
		updatedAt:                  updatedAt,
		authProvider:               authProvider,
		passwordHash:               passwordHash,
		emailVerified:              emailVerified,
		emailVerificationToken:     emailVerificationToken,
		emailVerificationExpiresAt: emailVerificationExpiresAt,
		passwordResetToken:         passwordResetToken,
		passwordResetExpiresAt:     passwordResetExpiresAt,
		failedLoginAttempts:        failedLoginAttempts,
		lockedUntil:                lockedUntil,
	}
}

// ID returns the user ID.
func (u *User) ID() shared.ID {
	return u.id
}

// KeycloakID returns the Keycloak user ID (may be nil).
func (u *User) KeycloakID() *string {
	return u.keycloakID
}

// Email returns the user email.
func (u *User) Email() string {
	return u.email
}

// Name returns the user name.
func (u *User) Name() string {
	return u.name
}

// AvatarURL returns the user avatar URL.
func (u *User) AvatarURL() string {
	return u.avatarURL
}

// Phone returns the user phone number.
func (u *User) Phone() string {
	return u.phone
}

// Status returns the user status.
func (u *User) Status() Status {
	return u.status
}

// Preferences returns the user preferences.
func (u *User) Preferences() Preferences {
	return u.preferences
}

// LastLoginAt returns the last login timestamp.
func (u *User) LastLoginAt() *time.Time {
	return u.lastLoginAt
}

// CreatedAt returns the creation timestamp.
func (u *User) CreatedAt() time.Time {
	return u.createdAt
}

// UpdatedAt returns the last update timestamp.
func (u *User) UpdatedAt() time.Time {
	return u.updatedAt
}

// UpdateProfile updates the user profile.
func (u *User) UpdateProfile(name, phone, avatarURL string) {
	u.name = name
	u.phone = phone
	u.avatarURL = avatarURL
	u.updatedAt = time.Now().UTC()
}

// UpdateEmail updates the user email.
func (u *User) UpdateEmail(email string) error {
	email = NormalizeEmail(email)
	if email == "" {
		return fmt.Errorf("%w: email is required", shared.ErrValidation)
	}
	u.email = email
	u.updatedAt = time.Now().UTC()
	return nil
}

// UpdatePreferences updates the user preferences.
func (u *User) UpdatePreferences(prefs Preferences) {
	u.preferences = prefs
	u.updatedAt = time.Now().UTC()
}

// UpdateLastLogin updates the last login timestamp to now.
func (u *User) UpdateLastLogin() {
	now := time.Now().UTC()
	u.lastLoginAt = &now
	u.updatedAt = now
}

// SyncFromKeycloak updates user info from Keycloak claims.
func (u *User) SyncFromKeycloak(email, name string) {
	email = NormalizeEmail(email)
	if email != "" && email != u.email {
		u.email = email
	}
	if name != "" && name != u.name {
		u.name = name
	}
	u.UpdateLastLogin()
}

// IsActive returns true if the user is active.
func (u *User) IsActive() bool {
	return u.status == StatusActive
}

// Note: User-level Suspend/Activate/Deactivate methods were removed
// because this build has no admin path that calls them. Member
// access is managed at the membership level via TenantService.SuspendMember
// / ReactivateMember (see internal/app/tenant). The
// `users.status` column and StatusInactive/StatusSuspended constants
// are kept so an operator can flip the column directly via SQL for
// incident response — the login flow in auth_service.go honours the
// "suspended" value as a defense-in-depth check.

// =============================================================================
// Local Auth Getters
// =============================================================================

// AuthProvider returns the authentication provider.
func (u *User) AuthProvider() AuthProvider {
	return u.authProvider
}

// PasswordHash returns the password hash (nil for OIDC users).
func (u *User) PasswordHash() *string {
	return u.passwordHash
}

// EmailVerified returns whether the email is verified.
func (u *User) EmailVerified() bool {
	return u.emailVerified
}

// EmailVerificationToken returns the email verification token.
func (u *User) EmailVerificationToken() *string {
	return u.emailVerificationToken
}

// EmailVerificationExpiresAt returns when the verification token expires.
func (u *User) EmailVerificationExpiresAt() *time.Time {
	return u.emailVerificationExpiresAt
}

// PasswordResetToken returns the password reset token.
func (u *User) PasswordResetToken() *string {
	return u.passwordResetToken
}

// PasswordResetExpiresAt returns when the password reset token expires.
func (u *User) PasswordResetExpiresAt() *time.Time {
	return u.passwordResetExpiresAt
}

// FailedLoginAttempts returns the number of failed login attempts.
func (u *User) FailedLoginAttempts() int {
	return u.failedLoginAttempts
}

// LockedUntil returns when the account lockout expires.
func (u *User) LockedUntil() *time.Time {
	return u.lockedUntil
}

// =============================================================================
// Local Auth Methods
// =============================================================================

// IsLocalUser returns true if this is a local auth user.
func (u *User) IsLocalUser() bool {
	return u.authProvider == AuthProviderLocal
}

// IsOIDCUser returns true if this is an OIDC auth user.
func (u *User) IsOIDCUser() bool {
	return u.authProvider == AuthProviderOIDC
}

// IsLocked returns true if the account is currently locked.
func (u *User) IsLocked() bool {
	if u.lockedUntil == nil {
		return false
	}
	return time.Now().Before(*u.lockedUntil)
}

// IsPendingSetup reports whether the account was provisioned for the user
// (by an administrator) and has never been used: a local account with no
// password that has never signed in. Only such an account may be handed a new
// one-time set-password link by an administrator; a used account belongs to
// its owner and recovers through forgot-password.
func (u *User) IsPendingSetup() bool {
	return u.authProvider == AuthProviderLocal && u.passwordHash == nil && u.lastLoginAt == nil
}

// CanLogin returns true if the user can attempt to login.
func (u *User) CanLogin() bool {
	return u.IsActive() && !u.IsLocked()
}

// SetPasswordHash sets the password hash for local auth users.
func (u *User) SetPasswordHash(hash string) error {
	if u.authProvider != AuthProviderLocal {
		return fmt.Errorf("%w: cannot set password for OIDC users", shared.ErrValidation)
	}
	u.passwordHash = &hash
	u.updatedAt = time.Now().UTC()
	return nil
}

// VerifyEmail marks the email as verified.
func (u *User) VerifyEmail() {
	u.emailVerified = true
	u.emailVerificationToken = nil
	u.emailVerificationExpiresAt = nil
	u.updatedAt = time.Now().UTC()
}

// MarkEmailUnverified records that the address was not proved: used for an
// account created by a social sign-in whose provider is not authoritative for
// the address. Such an account cannot claim an invitation or join an
// organization by domain until the address is verified another way.
func (u *User) MarkEmailUnverified() {
	u.emailVerified = false
	u.updatedAt = time.Now().UTC()
}

// SetEmailVerificationToken sets a new email verification token.
func (u *User) SetEmailVerificationToken(token string, expiresAt time.Time) {
	u.emailVerificationToken = &token
	u.emailVerificationExpiresAt = &expiresAt
	u.emailVerified = false
	u.updatedAt = time.Now().UTC()
}

// IsEmailVerificationTokenValid returns true if the verification token is valid.
func (u *User) IsEmailVerificationTokenValid(token string) bool {
	if u.emailVerificationToken == nil || u.emailVerificationExpiresAt == nil {
		return false
	}
	if *u.emailVerificationToken != token {
		return false
	}
	return time.Now().Before(*u.emailVerificationExpiresAt)
}

// SetPasswordResetToken sets a new password reset token.
func (u *User) SetPasswordResetToken(token string, expiresAt time.Time) {
	u.passwordResetToken = &token
	u.passwordResetExpiresAt = &expiresAt
	u.updatedAt = time.Now().UTC()
}

// ClearPasswordResetToken clears the password reset token.
func (u *User) ClearPasswordResetToken() {
	u.passwordResetToken = nil
	u.passwordResetExpiresAt = nil
	u.updatedAt = time.Now().UTC()
}

// IsPasswordResetTokenValid returns true if the reset token is valid.
func (u *User) IsPasswordResetTokenValid(token string) bool {
	if u.passwordResetToken == nil || u.passwordResetExpiresAt == nil {
		return false
	}
	if *u.passwordResetToken != token {
		return false
	}
	return time.Now().Before(*u.passwordResetExpiresAt)
}

// MaxLockoutDuration caps the backed-off account lockout.
const MaxLockoutDuration = 24 * time.Hour

// LockoutMaxDoublings bounds the exponent so the doubling cannot overflow.
const LockoutMaxDoublings = 20

// LockoutAfter returns the lock a counted failure starts when it brings the
// account's failure count to attempts, or 0 when it starts none. The
// maxAttempts-th failure locks for base; each further run of maxAttempts
// failures locks again for twice the previous lock, up to MaxLockoutDuration.
// A guesser who rotates source addresses therefore gets at most maxAttempts
// guesses per lock window, and the windows grow.
// UserRepository.RecordFailedLogin applies the same rule in one SQL statement.
func LockoutAfter(attempts, maxAttempts int, base time.Duration) time.Duration {
	if maxAttempts < 1 || attempts < maxAttempts || (attempts-maxAttempts)%maxAttempts != 0 {
		return 0
	}
	doublings := min((attempts-maxAttempts)/maxAttempts, LockoutMaxDoublings)
	return min(base*time.Duration(1<<doublings), MaxLockoutDuration)
}

// FailureAgeStep is the time without a failure and without a lock that takes
// away one run of maxAttempts failures. It equals MaxLockoutDuration, so
// waiting never earns more guesses than the longest lock allows
// (docs/specs/sign-in-with-the-right-password.md).
const FailureAgeStep = 24 * time.Hour

// Why a failure was counted, as the platform console shows it.
const (
	FailedLoginWrongPassword = "wrong_password"
	FailedLoginWrongCode     = "wrong_code"
)

// FailedLogin is one refused try of a password or a code.
type FailedLogin struct {
	MaxAttempts int
	Lockout     time.Duration
	// Reason is one of the FailedLogin constants, or empty when neither fits.
	Reason string
	// DuringLock: the account was locked when the try was checked. Such a try
	// is refused whatever was typed, so it counts nothing, moves no lock and
	// delays no aging. The write still happens, so that it costs the same.
	DuringLock bool
}

// AgedFailures is how many of the failures still count at now: every
// FailureAgeStep since the later of the last failure and the end of the lock
// takes away maxAttempts of them. Failures of unknown age count no more.
func AgedFailures(attempts, maxAttempts int, lastFailed, lockedUntil *time.Time, now time.Time) int {
	quietSince := lastFailed
	if quietSince == nil || (lockedUntil != nil && lockedUntil.After(*quietSince)) {
		quietSince = lockedUntil
	}
	if quietSince == nil {
		return 0
	}
	steps := max(0, int(now.Sub(*quietSince)/FailureAgeStep))
	return max(0, attempts-max(maxAttempts, 1)*steps)
}

// SetLastFailedLogin restores the time of the last counted failure.
func (u *User) SetLastFailedLogin(at *time.Time) { u.lastFailedLoginAt = at }

// RecordFailedLogin mirrors UserRepository.RecordFailedLogin on the entity:
// the older failures age, this one counts, and the account locks per
// LockoutAfter. A try during a lock changes nothing.
func (u *User) RecordFailedLogin(f FailedLogin) {
	now := time.Now().UTC()
	u.updatedAt = now
	if f.DuringLock {
		return
	}
	u.failedLoginAttempts = AgedFailures(u.failedLoginAttempts, f.MaxAttempts, u.lastFailedLoginAt, u.lockedUntil, now) + 1
	u.lastFailedLoginAt = &now
	if d := LockoutAfter(u.failedLoginAttempts, max(f.MaxAttempts, 1), f.Lockout); d > 0 {
		lockUntil := now.Add(d)
		u.lockedUntil = &lockUntil
	}
}

// RecordSuccessfulLogin clears failed login attempts and updates last login.
func (u *User) RecordSuccessfulLogin() {
	u.failedLoginAttempts = 0
	u.lockedUntil = nil
	u.UpdateLastLogin()
}

// Unlock unlocks the user account.
func (u *User) Unlock() {
	u.lockedUntil = nil
	u.failedLoginAttempts = 0
	u.updatedAt = time.Now().UTC()
}

// ClearEmailVerificationToken drops the pending verification link.
func (u *User) ClearEmailVerificationToken() {
	u.emailVerificationToken = nil
	u.emailVerificationExpiresAt = nil
	u.updatedAt = time.Now().UTC()
}
