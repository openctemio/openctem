package admin

import (
	"context"
	"crypto/subtle"
	"fmt"
	"regexp"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/platformauthz"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Console authentication (RFC-022): an administrator signs in on the normal
// /login page with their users-table account, then opens the console with a
// mandatory TOTP second factor, backed by server-side sessions. API-key
// authentication on AdminUser is separate and unchanged.

const (
	// SessionTTL is the absolute lifetime of a verified console session.
	SessionTTL = 8 * time.Hour
	// MaxVerifiedSessions caps the verified sessions one administrator may
	// hold at once; opening another ends the oldest.
	MaxVerifiedSessions = 3
	// SessionIdleTimeout ends a verified session that has not been used:
	// 15 minutes, the inactivity bound for the highest authenticator
	// assurance level (the absolute lifetime above stays under its 12 hours).
	SessionIdleTimeout = 15 * time.Minute
	// PendingMFATTL is how long a started console session may wait for its TOTP.
	PendingMFATTL = 5 * time.Minute
	// StepUpWindow is how long one step-up confirmation covers the protected
	// actions of the same console session.
	StepUpWindow = 5 * time.Minute
	// FreshStepUpWindow is how recent a security-key confirmation must be for
	// an action that asks for a fresh check (RequireAdminFreshStepUp). The
	// confirmation names that action and is spent by it.
	FreshStepUpWindow = time.Minute
)

// stepUpAction is the shape of a protected action's name (the purpose of
// RequireAdminStepUp).
var stepUpAction = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,79}$`)

// ValidStepUpAction reports whether action has the shape of a protected
// action's name. An unknown name confirms nothing: it matches no action.
func ValidStepUpAction(action string) bool { return stepUpAction.MatchString(action) }

// StepUpConfirmation is the one action and target an unlock also confirms:
// stored with the elevation, spent once within FreshStepUpWindow of At.
type StepUpConfirmation struct {
	Action string
	Target string
	// NonceHash is the hash of the value the requesting dialog holds; the act
	// must present that value.
	NonceHash string
	At        time.Time
}

// ElevateAction is the protected action of an unlock. A security-key
// confirmation for it says which act it also confirms, UnlockProofTarget.
const ElevateAction = "console.elevate"

// BoundStepUpTarget is the stored target of a confirmation that also needs the
// requesting dialog's value.
func BoundStepUpTarget(target, nonceHash string) string { return target + "#" + nonceHash }

// UnlockProofTarget says what an unlock confirms besides itself: "none" for a
// plain unlock.
func UnlockProofTarget(c *StepUpConfirmation) string {
	if c == nil {
		return "none"
	}
	return c.Action + " " + BoundStepUpTarget(c.Target, c.NonceHash)
}

// UnlockMarkAction is the stored action of the confirmation an unlock gives for
// an act. It differs from the act's own name so that a server which compares
// neither target nor value, as an earlier release does, never finds it.
func UnlockMarkAction(action string) string { return "unlock:" + action }

// FreshMarkPays reports whether the stored confirmation (storedAction,
// storedTarget) pays for a request for action on target. One given with an
// unlock, and one for an unlock itself, must name exactly this target. A
// security-key confirmation of another action names none.
func FreshMarkPays(action, storedAction, storedTarget, target string) bool {
	switch storedAction {
	case UnlockMarkAction(action):
	case action:
		if action != ElevateAction {
			return storedTarget == ""
		}
	default:
		return false
	}
	return storedTarget != "" && subtle.ConstantTimeCompare([]byte(storedTarget), []byte(target)) == 1
}

type paidByUnlockKey struct{}

// WithPaidByUnlockRecord lets the protected-action check record that the
// confirmation given with an unlock paid for this request.
func WithPaidByUnlockRecord(ctx context.Context) context.Context {
	return context.WithValue(ctx, paidByUnlockKey{}, new(bool))
}

// RecordPaidByUnlock marks the request of ctx as paid by an unlock.
func RecordPaidByUnlock(ctx context.Context) {
	if v, ok := ctx.Value(paidByUnlockKey{}).(*bool); ok {
		*v = true
	}
}

// PaidByUnlock reports whether an unlock's confirmation paid for the request.
func PaidByUnlock(ctx context.Context) bool {
	v, ok := ctx.Value(paidByUnlockKey{}).(*bool)
	return ok && *v
}

type stepUpTargetKey struct{}

// WithStepUpTarget names what the protected action of this request acts on,
// so a confirmation bound to a target pays only for that one.
func WithStepUpTarget(ctx context.Context, target string) context.Context {
	return context.WithValue(ctx, stepUpTargetKey{}, target)
}

// StepUpTarget is the target of ctx, empty when the route names none.
func StepUpTarget(ctx context.Context) string {
	v, _ := ctx.Value(stepUpTargetKey{}).(string)
	return v
}

type stepUpConfirmationKey struct{}

// WithStepUpConfirmation carries the confirmation an elevation asked for,
// after it was checked against the allowlist.
func WithStepUpConfirmation(ctx context.Context, c StepUpConfirmation) context.Context {
	return context.WithValue(ctx, stepUpConfirmationKey{}, c)
}

// StepUpConfirmationFrom returns the checked confirmation of ctx, or nil.
func StepUpConfirmationFrom(ctx context.Context) *StepUpConfirmation {
	c, ok := ctx.Value(stepUpConfirmationKey{}).(StepUpConfirmation)
	if !ok {
		return nil
	}
	return &c
}

type freshStepUpKey struct{}

// WithFreshStepUp marks ctx so that the protected-action check accepts only a
// fresh authenticator code or a just-given, single-use security-key
// confirmation, never the session's step-up window.
func WithFreshStepUp(ctx context.Context) context.Context {
	return context.WithValue(ctx, freshStepUpKey{}, true)
}

// FreshStepUpRequired reports whether ctx was marked by WithFreshStepUp.
func FreshStepUpRequired(ctx context.Context) bool {
	v, _ := ctx.Value(freshStepUpKey{}).(bool)
	return v
}

type freshOpensWindowKey struct{}

// WithFreshStepUpOpensWindow is WithFreshStepUp for an action that is itself
// the gateway to others (elevating the session): it takes only a fresh code
// or a just-given key confirmation, and a successful check then opens the
// session's step-up window, so the first protected action after it needs no
// second code.
func WithFreshStepUpOpensWindow(ctx context.Context) context.Context {
	return context.WithValue(WithFreshStepUp(ctx), freshOpensWindowKey{}, true)
}

// FreshStepUpOpensWindow reports whether ctx was marked by
// WithFreshStepUpOpensWindow.
func FreshStepUpOpensWindow(ctx context.Context) bool {
	v, _ := ctx.Value(freshOpensWindowKey{}).(bool)
	return v
}

type backgroundRequestKey struct{}

// WithBackgroundRequest marks ctx as a read the console made on its own (a
// periodic refresh while nobody touches the page). Such a request is
// authenticated as usual but does not count as activity, so an unattended
// tab still reaches SessionIdleTimeout.
func WithBackgroundRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, backgroundRequestKey{}, true)
}

// IsBackgroundRequest reports whether ctx was marked by WithBackgroundRequest.
func IsBackgroundRequest(ctx context.Context) bool {
	v, _ := ctx.Value(backgroundRequestKey{}).(bool)
	return v
}

// Credentials are an admin's console second factor. Absent (nil) until the
// admin first opens the console and is issued a secret to enroll.
type Credentials struct {
	AdminID            shared.ID
	MFASecretEncrypted string
	MFAEnabled         bool
	MFALastStep        int64
	// UpdatedAt is when the row was last written: for a secret that waits for
	// its first code, when it was made. Read only.
	UpdatedAt time.Time
}

// Session is a server-side console session. Pending sessions (MFAVerified
// false) only allow completing the TOTP step.
type Session struct {
	ID          shared.ID
	AdminID     shared.ID
	TokenHash   string
	MFAVerified bool
	CreatedAt   time.Time
	ExpiresAt   time.Time
	LastSeenAt  time.Time
	IP          string
	UserAgent   string
	// AuthMethod is how the first factor was proven: AuthMethodPassword (the
	// /login session) or AuthMethodIdP (the platform identity provider).
	AuthMethod string
	// StepUpAt is when this session last confirmed a protected action with a
	// fresh code; nil when it never did.
	StepUpAt *time.Time
	// EnrollmentRequired is computed on each request, never stored: "require
	// WebAuthn" is on and this administrator has not registered enough
	// authenticators and recovery codes yet, so the session may only enroll.
	EnrollmentRequired bool
	// ElevatedRole and ElevatedUntil: the role this session acts as until
	// then (time-boxed elevation); without them, read-only.
	ElevatedRole  AdminRole
	ElevatedUntil *time.Time
	// PendingIdPIssuer and PendingIdPSubject: on a pending session opened by
	// the first IdP sign-in of an unbound administrator, the IdP identity to
	// bind once this administrator proves their own console second factor.
	// Empty otherwise. An IdP identity is never bound by email alone.
	PendingIdPIssuer  string
	PendingIdPSubject string
}

// Elevation bounds.
const (
	ElevationMin = 15 * time.Minute
	ElevationMax = 60 * time.Minute
)

// ElevatedAs is the platform role the session acts as at now (RFC-134), or
// "" when it is not elevated. ElevatedRole holds a role key, or a tier name
// (super_admin, ops_admin) written before platform roles.
func (s *Session) ElevatedAs(now time.Time) platformauthz.RoleKey {
	if s == nil || s.ElevatedUntil == nil || !now.Before(*s.ElevatedUntil) {
		return ""
	}
	k, ok := platformauthz.ElevationTarget(string(s.ElevatedRole))
	if !ok {
		return ""
	}
	return k
}

// ActingRole is the tier the session acts at now: the tier of the role it is
// elevated as while the elevation lasts, else read-only.
func (s *Session) ActingRole(now time.Time) AdminRole {
	if k := s.ElevatedAs(now); k != "" {
		return AdminRole(platformauthz.TierOf(k))
	}
	return AdminRoleReadonly
}

// SteppedUp reports whether the session confirmed a protected action within
// StepUpWindow of now.
func (s *Session) SteppedUp(now time.Time) bool {
	return s != nil && s.StepUpAt != nil && !now.Before(*s.StepUpAt) && now.Sub(*s.StepUpAt) < StepUpWindow
}

// Console session authentication methods.
const (
	AuthMethodPassword = "password"
	AuthMethodIdP      = "idp"
)

// Usable reports whether a verified session can authenticate a request at now.
func (s *Session) Usable(now time.Time) bool {
	return s.MFAVerified && now.Before(s.ExpiresAt) && now.Sub(s.LastSeenAt) < SessionIdleTimeout
}

// ConsoleRepository persists console credentials and sessions.
type ConsoleRepository interface {
	// GetCredentials returns ErrCredentialsNotFound when none are set.
	GetCredentials(ctx context.Context, adminID shared.ID) (*Credentials, error)
	// SaveCredentials upserts the credentials row.
	SaveCredentials(ctx context.Context, c *Credentials) error
	// DeleteCredentials removes the second factor (reset for a lost authenticator).
	DeleteCredentials(ctx context.Context, adminID shared.ID) error
	// AdvanceMFAStep atomically records step as used, returning false when step
	// is not newer than the last accepted one (a replayed code).
	AdvanceMFAStep(ctx context.Context, adminID shared.ID, step int64) (bool, error)

	CreateSession(ctx context.Context, s *Session) error
	// GetSessionByTokenHash returns ErrSessionNotFound when absent.
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (*Session, error)
	TouchSession(ctx context.Context, id shared.ID, at time.Time) error
	// MarkSessionStepUp records a step-up confirmation on a verified session.
	MarkSessionStepUp(ctx context.Context, id shared.ID, at time.Time) error
	// MarkSessionFreshStepUp records a security-key confirmation given for
	// exactly one action on a verified session. It is separate from the
	// step-up mark: neither stands for the other. A later one replaces it.
	// An empty target binds the confirmation to the action alone.
	MarkSessionFreshStepUp(ctx context.Context, id shared.ID, action, target string, at time.Time) error
	// ConsumeSessionFreshStepUp atomically clears the session's fresh
	// confirmation when it pays for this request (FreshMarkPays) and was given
	// no earlier than notBefore: it can pay for that one action only. A
	// request it does not pay for leaves it unchanged. bound reports that the
	// spent confirmation named a target.
	ConsumeSessionFreshStepUp(ctx context.Context, id shared.ID, action, target string, notBefore time.Time) (ok, bound bool, err error)
	// SetSessionElevation sets (role non-empty) or ends (role empty) the
	// time-boxed elevation of a verified session. In the same write it stores
	// confirm, or clears an earlier fresh confirmation when confirm is nil.
	SetSessionElevation(ctx context.Context, id shared.ID, role AdminRole, until *time.Time, reason string, confirm *StepUpConfirmation) error
	DeleteSession(ctx context.Context, id shared.ID) error
	// DeleteSessionsForAdmin ends every session of one admin.
	DeleteSessionsForAdmin(ctx context.Context, adminID shared.ID) error
	// EndOldestVerifiedSessions keeps the newest `keep` verified sessions of
	// one admin and ends the rest, returning how many it ended.
	EndOldestVerifiedSessions(ctx context.Context, adminID shared.ID, keep int) (int64, error)
	// DeleteExpiredSessions removes sessions past their absolute expiry.
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error)
	// DeletePasswordSessionsExceptBreakGlass ends every password-authenticated
	// session of a non-break-glass administrator (when "require IdP" turns on).
	DeletePasswordSessionsExceptBreakGlass(ctx context.Context) (int64, error)
}

// Console authentication errors.
var (
	ErrCredentialsNotFound = fmt.Errorf("%w: admin console credentials not set", shared.ErrNotFound)
	ErrSessionNotFound     = fmt.Errorf("%w: admin session not found", shared.ErrNotFound)
	ErrInvalidCredentials  = fmt.Errorf("%w: invalid credentials", shared.ErrUnauthorized)
	ErrInvalidMFACode      = fmt.Errorf("%w: invalid verification code", shared.ErrUnauthorized)
	ErrAccountLocked       = fmt.Errorf("%w: account temporarily locked", shared.ErrForbidden)
	// ErrStepUpUnavailable: a step-up needs the console's own authenticator, and
	// this administrator has none enrolled (for example, it only ever signed in
	// through the platform identity provider).
	ErrStepUpUnavailable = fmt.Errorf("%w: enroll the console authenticator to confirm this action", shared.ErrForbidden)
	// ErrStepUpRequired: a protected action without a fresh code, outside the
	// session's step-up window.
	ErrStepUpRequired = fmt.Errorf("%w: confirm this action with a fresh code", shared.ErrUnauthorized)
	// ErrInvalidStepUpAction refuses a confirmation for something that is not an action name.
	ErrInvalidStepUpAction = fmt.Errorf("%w: not the name of a protected action", shared.ErrValidation)
	// ErrNotSignedIn: no valid /login session behind the request.
	ErrNotSignedIn = fmt.Errorf("%w: sign in first", shared.ErrUnauthorized)
	// ErrNotPlatformAdmin: the signed-in account is not an active administrator.
	ErrNotPlatformAdmin = fmt.Errorf("%w: this account is not a platform administrator", shared.ErrForbidden)
	// ErrPasswordSignInRequired: the console opens only from a password sign-in,
	// so an organization's SSO/SAML provider can never authenticate an admin.
	ErrPasswordSignInRequired = fmt.Errorf("%w: platform administrators sign in with their password", shared.ErrForbidden)
	// ErrIdPSignInRequired: "require IdP" is on and this administrator is not
	// break-glass, so the local password path is refused.
	ErrIdPSignInRequired = fmt.Errorf("%w: sign in to the console with the identity provider", shared.ErrForbidden)
	// ErrPasswordChangeRequired: the session may only change the temporary password.
	ErrPasswordChangeRequired = fmt.Errorf("%w: change your temporary password first", shared.ErrForbidden)
)
