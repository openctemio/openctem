package auth

// TOTP two-factor authentication for organization users who sign in with a
// local password.
//
// Login flow when a second step is needed:
//
//	POST /auth/login           password OK → MFA challenge (opaque, 5 min, no session)
//	POST /auth/mfa/verify      challenge + TOTP or recovery code → session + refresh token
//
// When an organization the user belongs to requires 2FA and the user has not
// enrolled, the challenge is an enrollment challenge instead:
//
//	POST /auth/mfa/enroll/start    challenge → secret + otpauth URI + setup token
//	POST /auth/mfa/enroll/confirm  challenge + code → recovery codes + session
//
// A challenge is never a session: it is a random string (not a JWT), stored
// only as a SHA-256 hash, accepted by nothing but the steps above, single use,
// and burned after MaxChallengeAttempts wrong codes. Wrong codes also count
// against the account's existing failed-login lockout, and the failed-login
// counter is NOT reset by a correct password alone while a second step is
// pending, so alternating "correct password, wrong code" cannot brute-force
// the code.
//
// A start makes a new secret and forgets the pending one, unless the caller
// brings the setup token of that pending secret (only a browser that was shown
// it has one): then the same secret is shown again, so a reload does not make
// the entry a person has just scanned useless
// (docs/specs/authenticator-setup-keeps-its-code.md).
//
// Federated users (SSO/SAML/OAuth) never reach this code: Login refuses them
// before the password check and their identity provider owns the second
// factor. Token-mint enforcement of the organization policy skips federated
// sessions for the same reason, so they are never double-prompted.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/crypto"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/password"
	"github.com/openctemio/openctem/server/pkg/totp"
)

// DefaultMFAIssuer is the issuer label shown by authenticator apps.
const DefaultMFAIssuer = brand.DefaultName

// MFAIssuer is the issuer label of a new authenticator entry: the product
// name and the host people sign in to, e.g. "OpenCTEM (app.example.com)". A
// person with an account on two installations (a staging and a production
// one) then sees two entries they can tell apart; with the name alone both
// entries look the same and the code of the other one is refused. Only new
// enrolments use it: an existing entry keeps the label it was created with,
// and the secret is untouched. The host is the hostname only (no port: a
// colon would split the otpauth label).
func MFAIssuer(name, appURL string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = DefaultMFAIssuer
	}
	u, err := url.Parse(strings.TrimSpace(appURL))
	if err != nil {
		return name
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || strings.ContainsAny(host, ":()") {
		return name
	}
	return name + " (" + host + ")"
}

// recoveryCodeAlphabet omits look-alike characters (0/o, 1/l/i).
const recoveryCodeAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"

// recoveryCodeLength is the number of significant characters in a recovery
// code (~49 bits of entropy), displayed as two groups of five.
const recoveryCodeLength = 10

// recoveryCodeBcryptCost keeps verifying up to ten stored hashes well under a
// second while still making an offline guess of a leaked hash expensive.
const recoveryCodeBcryptCost = 10

var (
	// ErrMFAChallengeInvalid: the challenge token is unknown, expired, used,
	// burned by too many attempts, or for a different step.
	ErrMFAChallengeInvalid = errors.New("invalid or expired two-factor verification")
	// ErrMFACodeInvalid: the code (TOTP or recovery) was wrong or already used.
	ErrMFACodeInvalid = errors.New("invalid verification code")
	// ErrMFANotEnabled: the operation needs 2FA to be on.
	ErrMFANotEnabled = errors.New("two-factor authentication is not enabled")
	// ErrMFAAlreadyEnabled: setup was requested while 2FA is already on.
	ErrMFAAlreadyEnabled = errors.New("two-factor authentication is already enabled")
	// ErrMFANoPendingSetup: enable was called without a setup first.
	ErrMFANoPendingSetup = errors.New("start two-factor setup first")
	// ErrMFANotSupported: the account signs in through an identity provider,
	// which owns the second factor.
	ErrMFANotSupported = errors.New("two-factor authentication is managed by your identity provider")
	// ErrMFAEnrollmentRequired: an organization requires 2FA and this session
	// has not been through it: a password session whose user has not enrolled,
	// or a federated session not issued by that organization's own IdP.
	ErrMFAEnrollmentRequired = errors.New("this organization requires two-factor authentication")
	// ErrSSOMFAEvidenceRequired: the organization requires its identity
	// provider to prove a second factor and this sign-in carried no proof.
	// It is an ErrMFAEnrollmentRequired, so callers that only know that
	// error still refuse the token.
	ErrSSOMFAEvidenceRequired = fmt.Errorf("%w: the identity provider did not confirm a second factor", ErrMFAEnrollmentRequired)
	// ErrMFAUnavailable: the server was started without 2FA storage.
	ErrMFAUnavailable = errors.New("two-factor authentication is not available")
	// ErrMFAFederatedSession: a session issued by an organization's own
	// identity provider cannot start our second-factor step: that provider
	// owns the second factor.
	ErrMFAFederatedSession = errors.New("this session was started through an organization's identity provider; sign in with your password to set up two-factor authentication")
	// ErrMFANoOwnSignIn: as ErrMFAFederatedSession, for an account that has no
	// password either. The person cannot set up a second factor alone.
	ErrMFANoOwnSignIn = errors.New("this account signs in only through its organization's identity provider and has no second factor")
	// ErrReauthRequired: an enrollment challenge was asked for with a session
	// that was not signed in recently. Binding a first authenticator is
	// account takeover if a stolen refresh token alone could do it, so the
	// person signs in again with the password (as EnableMFA requires).
	ErrReauthRequired = errors.New("sign in again to set up two-factor authentication")
)

// sessionEnrollFreshness is how recently a session must have been signed in
// for its refresh token alone to start an enrollment challenge
// (SessionMFAChallenge). It covers sign-up or sign-in followed straight by
// accepting an invitation; an older session has to repeat the password login,
// like the self-service enable flow (current password plus a code). Verify
// challenges need no such window: completing one takes the authenticator.
const sessionEnrollFreshness = 15 * time.Minute

// SecurityNotifier tells a user about security-relevant changes to their
// account. Implementations must not block: calls happen after the change is
// committed and failures are only logged.
type SecurityNotifier interface {
	NotifyMFADisabled(ctx context.Context, email, name, ipAddress string)
	// NotifyMFAEnabled and NotifyMFAReplaced tell the person a second factor
	// was turned on or moved to a new authenticator, so a hijacked session
	// that binds its own authenticator is noticed.
	NotifyMFAEnabled(ctx context.Context, email, name, ipAddress string)
	NotifyMFAReplaced(ctx context.Context, email, name, ipAddress string)
	NotifyRecoveryCodeUsed(ctx context.Context, email, name, ipAddress string, remaining int)
	NotifyPasswordChanged(ctx context.Context, email, name, ipAddress string)
}

// SessionRevocationStore records revoked session ids so the authentication
// middleware can refuse access tokens of a revoked session immediately
// instead of when they expire. ttl only needs to outlive the access tokens.
type SessionRevocationStore interface {
	MarkSessionRevoked(ctx context.Context, sessionID string, ttl time.Duration) error
}

// MFAChallengeInfo is returned by Login (inside LoginResult) when the password
// was right but a second step is needed. Token is shown to the client once.
type MFAChallengeInfo struct {
	Token     string
	Purpose   mfa.Purpose
	ExpiresAt time.Time
	// Organizations names the organizations that require the second factor
	// from this user (set for enrollment challenges).
	Organizations []string
}

// MFAStatus describes a user's 2FA state for their account page.
type MFAStatus struct {
	// Supported is false for federated accounts (2FA is the IdP's job).
	Supported              bool       `json:"supported"`
	Enabled                bool       `json:"enabled"`
	EnabledAt              *time.Time `json:"enabled_at,omitempty"`
	RecoveryCodesRemaining int        `json:"recovery_codes_remaining"`
	// RequiredByOrganization is true when any organization the user belongs
	// to requires 2FA.
	RequiredByOrganization bool `json:"required_by_organization"`
	// GraceDueAt is set while the platform's two-factor floor covers the
	// user but their grace period has not ended: the date from which they
	// are gated at sign-in. They can set up 2FA now; creating credentials
	// already needs it.
	GraceDueAt *time.Time `json:"grace_due_at,omitempty"`
	// RequiredBy names who requires the factor (organizations by name, the
	// platform floor), in force or still in its grace period.
	RequiredBy MFAPolicyHolders `json:"required_by"`
	// CanTurnOff is false while anybody requires the factor or that could not
	// be read: POST /users/me/2fa/disable would refuse.
	CanTurnOff bool `json:"can_turn_off"`
	// EnrollThroughSession is true for an account that signs in only through
	// a social provider: it has no password for the self-service setup, so
	// the page sets the factor up with the session step
	// (POST /auth/mfa/enroll/session, within minutes of signing in).
	EnrollThroughSession bool `json:"enroll_through_session,omitempty"`
	// CompanySetup is true when this session may set the factor up with an
	// emailed or setup code in place of a password.
	CompanySetup bool `json:"company_setup,omitempty"`
}

// MFASetupTokenTTL is how long after a pending secret was last shown the same
// browser may be shown it again (and how long it keeps the setup token).
const MFASetupTokenTTL = 15 * time.Minute

// mfaFirstSetupWindow is how long after it was last shown the pending secret of
// a first setup can be confirmed. Longer than MFASetupTokenTTL, so a page left
// open does not refuse the code of the entry it shows.
const mfaFirstSetupWindow = time.Hour

// MFASetup is a secret awaiting confirmation.
type MFASetup struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	// SetupToken proves that this browser was shown the secret; given back at
	// the next start it shows the same one. Not part of the JSON form: the
	// handlers put it where page scripts do not see it.
	SetupToken string `json:"-"`
	// Existing: the account already has an authenticator; its code adds it to
	// this organization and no new secret is shown (company_factor.go).
	Existing bool `json:"existing,omitempty"`
}

// VerifyMFAInput is the second login step.
type VerifyMFAInput struct {
	Token        string
	Code         string
	RecoveryCode string
	IPAddress    string
	UserAgent    string
	// DeviceToken is the known-browser cookie.
	DeviceToken string
}

// CompleteMFAEnrollmentInput confirms an enrollment started from a login
// enrollment challenge.
type CompleteMFAEnrollmentInput struct {
	Token     string
	Code      string
	IPAddress string
	UserAgent string
	// DeviceToken is the known-browser cookie.
	DeviceToken string
}

// SetMFA enables two-factor authentication. Without it Login never asks for a
// second step and the /users/me/2fa endpoints report ErrMFAUnavailable.
func (s *AuthService) SetMFA(repo mfa.Repository, encryptor crypto.Encryptor, issuer string) {
	s.mfaRepo = repo
	s.companyFactors, _ = repo.(mfa.CompanyRepository)
	s.mfaEncryptor = encryptor
	if strings.TrimSpace(issuer) == "" {
		issuer = DefaultMFAIssuer
	}
	s.mfaIssuer = issuer
	s.recoveryHasher = password.New(password.WithCost(recoveryCodeBcryptCost))
}

// SetSecurityNotifier wires the account security e-mails.
func (s *AuthService) SetSecurityNotifier(n SecurityNotifier) {
	s.securityNotifier = n
}

// SetSessionRevocationStore wires immediate access-token revocation.
func (s *AuthService) SetSessionRevocationStore(store SessionRevocationStore) {
	s.revocations = store
}

func (s *AuthService) mfaEnabled() bool { return s.mfaRepo != nil && s.mfaEncryptor != nil }

// ---------------------------------------------------------------------------
// Login integration
// ---------------------------------------------------------------------------

// loginMFAChallenge decides whether a password login needs a second step and,
// if so, issues the challenge. nil means the login can complete now.
func (s *AuthService) loginMFAChallenge(ctx context.Context, u *userdom.User, ip, ua string) (*MFAChallengeInfo, error) {
	if !s.mfaEnabled() {
		return nil, nil
	}
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if err != nil && !errors.Is(err, mfa.ErrFactorNotFound) {
		return nil, fmt.Errorf("load mfa factor: %w", err)
	}
	if f != nil && f.Enabled {
		return s.issueMFAChallenge(ctx, u.ID(), mfa.PurposeVerify, ip, ua)
	}
	if orgs := s.mfaRequiringOrganizations(ctx, u.ID()); len(orgs) > 0 {
		return s.issueEnrollChallenge(ctx, u.ID(), orgs, ip, ua)
	}
	return nil, nil
}

// issueEnrollChallenge issues an enrollment challenge that names the
// organizations requiring it.
func (s *AuthService) issueEnrollChallenge(ctx context.Context, userID shared.ID, orgs []string, ip, ua string) (*MFAChallengeInfo, error) {
	info, err := s.issueMFAChallenge(ctx, userID, mfa.PurposeEnroll, ip, ua)
	if err != nil {
		return nil, err
	}
	info.Organizations = orgs
	return info, nil
}

func (s *AuthService) issueMFAChallenge(ctx context.Context, userID shared.ID, purpose mfa.Purpose, ip, ua string) (*MFAChallengeInfo, error) {
	return s.issueChallenge(ctx, &mfa.Challenge{UserID: userID, Purpose: purpose, IPAddress: ip, UserAgent: ua})
}

// issueChallenge stores c under a new token and returns the token once.
func (s *AuthService) issueChallenge(ctx context.Context, c *mfa.Challenge) (*MFAChallengeInfo, error) {
	token, err := password.GenerateSecureToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate mfa challenge: %w", err)
	}
	now := time.Now().UTC()
	c.ID, c.TokenHash = shared.NewID(), crypto.HashToken(token)
	c.CreatedAt, c.ExpiresAt = now, now.Add(mfa.ChallengeTTL)
	if err := s.mfaRepo.CreateChallenge(ctx, c); err != nil {
		return nil, err
	}
	return &MFAChallengeInfo{Token: token, Purpose: c.Purpose, ExpiresAt: c.ExpiresAt}, nil
}

// openChallenge loads a challenge for the given step, checks the account can
// still sign in, and counts the attempt.
func (s *AuthService) openChallenge(ctx context.Context, token string, purposes ...mfa.Purpose) (*mfa.Challenge, *userdom.User, error) {
	if !s.mfaEnabled() {
		return nil, nil, ErrMFAUnavailable
	}
	if strings.TrimSpace(token) == "" {
		return nil, nil, ErrMFAChallengeInvalid
	}
	c, err := s.mfaRepo.GetChallengeByTokenHash(ctx, crypto.HashToken(token))
	if err != nil {
		if errors.Is(err, mfa.ErrChallengeNotFound) {
			return nil, nil, ErrMFAChallengeInvalid
		}
		return nil, nil, err
	}
	if !slices.Contains(purposes, c.Purpose) || !c.Usable(time.Now()) {
		return nil, nil, ErrMFAChallengeInvalid
	}
	u, err := s.userRepo.GetByID(ctx, c.UserID)
	if err != nil {
		if shared.IsNotFound(err) {
			return nil, nil, ErrMFAChallengeInvalid
		}
		return nil, nil, fmt.Errorf("failed to get user: %w", err)
	}
	if !u.IsActive() {
		return nil, nil, ErrAccountSuspended
	}
	attempts, err := s.mfaRepo.RecordChallengeAttempt(ctx, c.ID)
	if err != nil {
		if errors.Is(err, mfa.ErrChallengeNotFound) {
			return nil, nil, ErrMFAChallengeInvalid
		}
		return nil, nil, err
	}
	if attempts > mfa.MaxChallengeAttempts {
		_, _ = s.mfaRepo.ConsumeChallenge(ctx, c.ID)
		return nil, nil, ErrMFAChallengeInvalid
	}
	return c, u, nil
}

// challengePlace places the second step of a sign-in and refuses while that
// place is paused. The password was right, so the pause may be stated.
func (s *AuthService) challengePlace(ctx context.Context, u *userdom.User, ip, browser string) (signInPlace, error) {
	place, err := s.placeOf(ctx, u.ID(), ip, browser)
	if err != nil {
		return signInPlace{}, err
	}
	// A code can only be tried past the first step, so the password count of
	// unknown places does not apply to it. One count covers all of them: codes
	// cannot be spread over networks.
	if place.unknown {
		place.door = userdom.Door{Kind: userdom.DoorSecondStep, Key: s.signInMAC("second-step", []byte(u.ID().String()))}
		place.unknown = false
	}
	if until := s.signInLocked(ctx, u.ID(), place); until != nil {
		return signInPlace{}, accountLockedUntil(until)
	}
	return place, nil
}

// secondFactorTry counts a checked code at sign-in before it is trusted, and
// audits a miss. A miss that pauses the place ends the challenge and says
// until when.
func (s *AuthService) secondFactorTry(ctx context.Context, c *mfa.Challenge, u *userdom.User, place signInPlace, ok bool, ip, ua string) error {
	allowed := s.trySignIn(ctx, u.ID(), place, ok, userdom.FailedLoginWrongCode)
	if ok && allowed {
		return nil
	}
	s.audit(ctx, auditapp.AuditContext{ActorID: u.ID().String(), ActorEmail: u.Email(), ActorIP: ip, UserAgent: ua},
		auditapp.NewFailureEvent(auditdom.ActionAuthMFAFailed, auditdom.ResourceTypeUser, u.ID().String(), nil).
			WithResourceName(u.Email()).
			WithMessage("Two-factor verification failed"))
	if until := s.signInLocked(ctx, u.ID(), place); until != nil {
		// Paused places get no further tries on this challenge.
		_, _ = s.mfaRepo.ConsumeChallenge(ctx, c.ID)
		return accountLockedUntil(until)
	}
	if !allowed {
		return accountLockedUntil(nil)
	}
	return ErrMFACodeInvalid
}

// auditAccountCodeFailure audits a wrong authenticator or recovery code typed
// on a signed-in account route (turn 2FA off, new recovery codes, move 2FA to
// a new authenticator). ownCheck counts it.
func (s *AuthService) auditAccountCodeFailure(ctx context.Context, actx auditapp.AuditContext, u *userdom.User, purpose string) {
	s.audit(ctx, actx, auditapp.NewFailureEvent(auditdom.ActionAuthMFAFailed, auditdom.ResourceTypeUser, u.ID().String(), nil).
		WithResourceName(u.Email()).
		WithMessage("Two-factor code refused on an account security change").
		WithMetadata("purpose", purpose))
}

// VerifyMFALogin completes a login that needed a second factor. On success it
// returns the same result a password-only login would have.
func (s *AuthService) VerifyMFALogin(ctx context.Context, input VerifyMFAInput) (*LoginResult, error) {
	c, u, err := s.openChallenge(ctx, input.Token, mfa.PurposeVerify, mfa.PurposeVerifySession)
	if err != nil {
		return nil, err
	}
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if err != nil || !f.Enabled {
		// 2FA was turned off after the challenge was issued.
		return nil, ErrMFAChallengeInvalid
	}
	place, err := s.challengePlace(ctx, u, input.IPAddress, input.DeviceToken)
	if err != nil {
		return nil, err
	}

	method := "totp"
	remaining := -1
	var ok bool
	var recovery *shared.ID
	switch {
	case strings.TrimSpace(input.Code) != "":
		ok, err = s.checkTOTP(ctx, f, input.Code)
	case strings.TrimSpace(input.RecoveryCode) != "":
		method = "recovery_code"
		recovery, remaining, err = s.findRecoveryCode(ctx, u.ID(), input.RecoveryCode)
		ok = recovery != nil
	default:
		return nil, fmt.Errorf("%w: a verification code is required", shared.ErrValidation)
	}
	if err != nil {
		return nil, err
	}
	if err := s.secondFactorTry(ctx, c, u, place, ok, input.IPAddress, input.UserAgent); err != nil {
		return nil, err
	}
	// Spent only once the try is accepted: a refused one keeps the code.
	if recovery != nil {
		spent, err := s.mfaRepo.ConsumeRecoveryCode(ctx, u.ID(), *recovery)
		if err != nil {
			return nil, err
		}
		if !spent {
			return nil, ErrMFACodeInvalid
		}
	}
	consumed, err := s.mfaRepo.ConsumeChallenge(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, ErrMFAChallengeInvalid
	}
	var continued *sessiondom.Session
	if c.Purpose == mfa.PurposeVerifySession {
		if continued, err = s.continuedSession(ctx, c); err != nil {
			return nil, err
		}
	}

	actx := auditapp.AuditContext{ActorID: u.ID().String(), ActorEmail: u.Email(), ActorIP: input.IPAddress, UserAgent: input.UserAgent}
	if method == "recovery_code" {
		s.audit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionAuthMFARecoveryCodeUsed, auditdom.ResourceTypeUser, u.ID().String()).
			WithResourceName(u.Email()).
			WithMessage("Signed in with a two-factor recovery code").
			WithMetadata("recovery_codes_remaining", remaining))
		if s.securityNotifier != nil {
			s.securityNotifier.NotifyRecoveryCodeUsed(ctx, u.Email(), u.Name(), input.IPAddress, remaining)
		}
	}

	u.RecordSuccessfulLogin()
	token := s.signedIn(ctx, u.ID(), place, input.DeviceToken)
	var res *LoginResult
	if continued != nil {
		res, err = s.continueWithOwnFactor(ctx, u, continued, method, input.IPAddress, input.UserAgent, f.OrganizationOnly)
	} else {
		res, err = s.completeLogin(ctx, u, input.IPAddress, input.UserAgent, nil, func(next *sessiondom.Session) {
			// Recorded at sign-in: it does not follow the authenticator later.
			next.SetSecondStepLimited(f.OrganizationOnly)
		})
	}
	if err != nil {
		return nil, err
	}
	res.DeviceToken = token
	return res, nil
}

// BeginMFAEnrollmentFromChallenge issues a secret to a user who was sent to
// enrollment by their organization's policy. The challenge stays open until
// CompleteMFAEnrollmentFromChallenge. setupToken is the one of an earlier start
// in the same browser, or empty (see beginSetup).
func (s *AuthService) BeginMFAEnrollmentFromChallenge(ctx context.Context, token, setupToken string) (*MFASetup, error) {
	_, u, err := s.openChallenge(ctx, token, mfa.PurposeEnroll)
	if err != nil {
		return nil, err
	}
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if err != nil && !errors.Is(err, mfa.ErrFactorNotFound) {
		return nil, err
	}
	if f != nil && f.Enabled {
		// 2FA was turned on after the challenge was issued: this sign-in
		// starts over and is asked for a code.
		return nil, ErrMFAChallengeInvalid
	}
	return s.beginSetup(ctx, u, f, setupToken)
}

// CompleteMFAEnrollmentFromChallenge confirms the enrollment with a code,
// turns 2FA on, signs out every earlier session of the user and signs the
// user in. The recovery codes are returned once.
func (s *AuthService) CompleteMFAEnrollmentFromChallenge(ctx context.Context, input CompleteMFAEnrollmentInput) (*LoginResult, []string, error) {
	c, u, err := s.openChallenge(ctx, input.Token, mfa.PurposeEnroll)
	if err != nil {
		return nil, nil, err
	}
	place, err := s.challengePlace(ctx, u, input.IPAddress, input.DeviceToken)
	if err != nil {
		return nil, nil, err
	}
	codes, err := s.activatePending(ctx, u, input.Code)
	if err != nil {
		if errors.Is(err, ErrMFACodeInvalid) {
			return nil, nil, s.secondFactorTry(ctx, c, u, place, false, input.IPAddress, input.UserAgent)
		}
		return nil, nil, err
	}
	if _, err := s.mfaRepo.ConsumeChallenge(ctx, c.ID); err != nil {
		return nil, nil, err
	}
	// Every session the user had predates the factor, including one that
	// asked for this challenge in place (invitation): none went through the
	// second step, so none may carry on. The login below opens the one that
	// did.
	s.secondFactorTurnedOn(ctx, auditapp.AuditContext{ActorID: u.ID().String(), ActorEmail: u.Email(), ActorIP: input.IPAddress, UserAgent: input.UserAgent}, u, shared.ID{}, "organization_policy")

	u.RecordSuccessfulLogin()
	s.signedIn(ctx, u.ID(), place, input.DeviceToken)
	// Enrolment just changed the credentials, on the database clock.
	token := s.browserTokenAfterChange(ctx, u.ID(), input.DeviceToken)
	res, err := s.completeLogin(ctx, u, input.IPAddress, input.UserAgent, nil)
	if err != nil {
		return nil, nil, err
	}
	res.DeviceToken = token
	return res, codes, nil
}

// ---------------------------------------------------------------------------
// Self-service (My account)
// ---------------------------------------------------------------------------

// GetMFAStatus returns the user's 2FA state.
func (s *AuthService) GetMFAStatus(ctx context.Context, userID string) (*MFAStatus, error) {
	u, err := s.mfaUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	st := &MFAStatus{Supported: isPasswordAccount(u)}
	if !st.Supported && isSocialAccount(u) {
		// No password to confirm a self-service change with: the factor is
		// set up through the signed-in session step instead
		// (SessionMFAChallenge, a recent sign-in), and turning it off is not
		// offered.
		st.Supported = true
		st.EnrollThroughSession = true
	}
	if !st.Supported {
		return st, nil
	}
	if !s.mfaEnabled() {
		st.Supported = false
		return st, nil
	}
	if err := s.fillMFAStatus(ctx, u, st); err != nil {
		return nil, err
	}
	return st, nil
}

// fillMFAStatus adds who requires a factor and what the account has.
func (s *AuthService) fillMFAStatus(ctx context.Context, u *userdom.User, st *MFAStatus) error {
	names, graceDue := s.mfaRequirements(ctx, u.ID())
	required := len(names) > 0
	st.RequiredByOrganization = required
	if !required && !graceDue.IsZero() {
		st.GraceDueAt = &graceDue
	}
	if holders, herr := s.mfaPolicyHolders(ctx, u.ID()); herr != nil {
		// Unknown: the page offers no "Turn off" (the API would refuse too).
		s.logger.Warn("mfa status: failed to read who requires 2FA", "user_id", u.ID().String(), "error", herr)
		st.CanTurnOff = false
	} else {
		st.RequiredBy = holders
		st.CanTurnOff = !holders.Any() && !st.EnrollThroughSession
	}
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if err != nil && !errors.Is(err, mfa.ErrFactorNotFound) {
		return err
	}
	if f != nil && f.Enabled {
		st.Enabled = true
		st.EnabledAt = f.EnabledAt
		codes, err := s.mfaRepo.ListUnusedRecoveryCodes(ctx, u.ID())
		if err != nil {
			return err
		}
		st.RecoveryCodesRemaining = len(codes)
	}
	return nil
}

// BeginMFASetup generates a new secret for the signed-in user. It does not
// change anything that authenticates until EnableMFA confirms a code.
// setupToken: see beginSetup.
func (s *AuthService) BeginMFASetup(ctx context.Context, userID, setupToken string) (*MFASetup, error) {
	u, err := s.mfaUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !isPasswordAccount(u) {
		return nil, ErrMFANotSupported
	}
	if !s.mfaEnabled() {
		return nil, ErrMFAUnavailable
	}
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if err != nil && !errors.Is(err, mfa.ErrFactorNotFound) {
		return nil, err
	}
	if f != nil && f.Enabled {
		return nil, ErrMFAAlreadyEnabled
	}
	return s.beginSetup(ctx, u, f, setupToken)
}

// EnableMFA confirms the pending secret with a code and turns 2FA on. It needs
// the current password: enabling signs out every other session, so with a
// stolen session alone an attacker could otherwise bind their own
// authenticator and lock the real user out (settings audit A-M1). Every
// other session of the user is signed out, so a session opened with a stolen
// password before 2FA was turned on does not survive it. The recovery codes
// are returned once and only their hashes are kept.
func (s *AuthService) EnableMFA(ctx context.Context, actx auditapp.AuditContext, userID, currentPassword, code string) ([]string, error) {
	u, err := s.mfaUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !isPasswordAccount(u) {
		return nil, ErrMFANotSupported
	}
	if !s.mfaEnabled() {
		return nil, ErrMFAUnavailable
	}
	if ok, err := s.ownPasswordCheck(ctx, u, currentPassword); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrPasswordMismatch
	}
	codes, err := s.activatePending(ctx, u, code)
	if err != nil {
		return nil, err
	}
	except, _ := shared.IDFromString(actx.SessionID)
	s.secondFactorTurnedOn(ctx, actx, u, except, "self_service")
	return codes, nil
}

// DisableMFA turns 2FA off. It needs the current password and a valid code
// (TOTP or an unused recovery code), so a hijacked session alone cannot
// strip the second factor. It is refused with an *MFARequiredError while an
// organization or the platform floor requires the factor (the person replaces
// their authenticator instead, BeginMFAReplacement). Turning it off signs out
// every other session of the user.
func (s *AuthService) DisableMFA(ctx context.Context, actx auditapp.AuditContext, userID, currentPassword, code string) error {
	u, err := s.mfaUser(ctx, userID)
	if err != nil {
		return err
	}
	if !isPasswordAccount(u) {
		return ErrMFANotSupported
	}
	if !s.mfaEnabled() {
		return ErrMFAUnavailable
	}
	if ok, err := s.ownPasswordCheck(ctx, u, currentPassword); err != nil {
		return err
	} else if !ok {
		return ErrPasswordMismatch
	}
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if err != nil || !f.Enabled {
		return ErrMFANotEnabled
	}
	// Decided before the code is checked, so a refusal never spends a
	// recovery code. An unreadable policy refuses (fail closed).
	holders, err := s.mfaPolicyHolders(ctx, u.ID())
	if err != nil {
		return err
	}
	if holders.Any() {
		return s.refuseMFADisableByPolicy(ctx, actx, u.ID(), u.Email(), holders)
	}
	if err := s.accountActsAllowed(ctx, u.ID(), actx.SessionID); err != nil {
		return err
	}
	ok, err := s.ownCodeCheck(ctx, f, code)
	if err != nil {
		return err
	}
	if !ok {
		s.auditAccountCodeFailure(ctx, actx, u, "disable")
		return ErrMFACodeInvalid
	}
	if err := s.mfaRepo.Disable(ctx, u.ID()); err != nil {
		return err
	}
	// The account is weaker from now on: a session opened elsewhere (perhaps
	// by whoever learned the password) must not carry on.
	except, _ := shared.IDFromString(actx.SessionID)
	s.revokeUserSessions(ctx, u.ID(), except)
	s.audit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionAuthMFADisabled, auditdom.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage("Two-factor authentication disabled; other sessions signed out").
		WithMetadata("other_sessions_ended", true))
	if s.securityNotifier != nil {
		s.securityNotifier.NotifyMFADisabled(ctx, u.Email(), u.Name(), actx.ActorIP)
	}
	return nil
}

// RegenerateRecoveryCodes replaces every recovery code. It needs a current
// TOTP code (not a recovery code) so it proves possession of the device.
func (s *AuthService) RegenerateRecoveryCodes(ctx context.Context, actx auditapp.AuditContext, userID, code string) ([]string, error) {
	u, err := s.mfaUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !isPasswordAccount(u) {
		return nil, ErrMFANotSupported
	}
	if !s.mfaEnabled() {
		return nil, ErrMFAUnavailable
	}
	if err := s.ownLocked(ctx, u.ID()); err != nil {
		return nil, err
	}
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if err != nil || !f.Enabled {
		return nil, ErrMFANotEnabled
	}
	ok, err := s.ownCheck(ctx, u.ID(), userdom.FailedLoginWrongCode, func() (bool, error) {
		return s.checkTOTP(ctx, f, code)
	})
	if err != nil {
		return nil, err
	}
	if !ok {
		s.auditAccountCodeFailure(ctx, actx, u, "recovery_codes")
		return nil, ErrMFACodeInvalid
	}
	codes, hashes, err := s.newRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := s.mfaRepo.ReplaceRecoveryCodes(ctx, u.ID(), hashes); err != nil {
		return nil, err
	}
	s.audit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionAuthMFARecoveryCodesRegenerated, auditdom.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage("Two-factor recovery codes regenerated"))
	return codes, nil
}

// LogSessionRevoked audits a user signing out one (or all other) sessions.
func (s *AuthService) LogSessionRevoked(ctx context.Context, actx auditapp.AuditContext, sessionID string, allOthers bool) {
	ev := auditapp.NewSuccessEvent(auditdom.ActionAuthSessionRevoked, auditdom.ResourceTypeToken, sessionID).
		WithMetadata("all_others", allOthers)
	if allOthers {
		ev = ev.WithMessage("Signed out all other sessions")
	} else {
		ev = ev.WithMessage("Signed out a session")
	}
	s.audit(ctx, actx, ev)
}

// ---------------------------------------------------------------------------
// Organization policy
// ---------------------------------------------------------------------------

// mfaRequiredByAnyOrganization reports whether any organization the user is
// a member of needs a second factor from them now (see mfaRequirements).
func (s *AuthService) mfaRequiredByAnyOrganization(ctx context.Context, userID shared.ID) bool {
	return len(s.mfaRequiringOrganizations(ctx, userID)) > 0
}

// mfaRequiringOrganizations names the organizations that need a second factor
// from the user now (see mfaRequirements).
func (s *AuthService) mfaRequiringOrganizations(ctx context.Context, userID shared.ID) []string {
	names, _ := s.mfaRequirements(ctx, userID)
	return names
}

// mfaRequirements names the organizations that need a second factor from the
// user NOW under any of the policies the token-mint gate applies: the
// organization's own 2FA (everyone, or administrators by effective
// privilege), the platform floor once its grace period has ended,
// allowed_with_mfa for a personal-address member (enforcePersonalPolicy), and
// a privileged outside member (enforceOutsidePrivilegePolicy). The login uses
// it to offer enrollment, so it must name an organization whenever the mint
// would refuse with ErrMFAEnrollmentRequired, or the person loops on sign-in
// forever.
//
// graceDue is the earliest due date of a requirement that comes only from the
// platform floor and is still in its grace period (zero: none).
//
// A tenant that cannot be read at all is skipped here: the mint gate
// re-checks per tenant and fails closed. An unreadable security section or a
// failed membership, grants or floor lookup counts as "required".
func (s *AuthService) mfaRequirements(ctx context.Context, userID shared.ID) (names []string, graceDue time.Time) {
	if s.tenantRepo == nil {
		return nil, time.Time{}
	}
	memberships, err := s.tenantRepo.GetUserMemberships(ctx, userID)
	if err != nil {
		s.logger.Warn("mfa policy: failed to load memberships", "user_id", userID.String(), "error", err)
		return nil, time.Time{}
	}
	for _, um := range memberships {
		tid, err := shared.IDFromString(um.TenantID)
		if err != nil {
			continue
		}
		t, err := s.tenantRepo.GetByID(ctx, tid)
		if err != nil || t == nil {
			continue
		}
		needs, due := s.tenantNeedsSecondFactor(ctx, t, tid, userID, um.Role)
		if needs {
			names = append(names, t.Name())
		} else if !due.IsZero() && (graceDue.IsZero() || due.Before(graceDue)) {
			graceDue = due
		}
	}
	return names, graceDue
}

// tenantNeedsSecondFactor says whether the tenant gates the user on 2FA now,
// and otherwise the due date of a floor-only requirement still in grace.
func (s *AuthService) tenantNeedsSecondFactor(ctx context.Context, t *tenantdom.Tenant, tid, userID shared.ID, baseRole string) (bool, time.Time) {
	sec, serr := t.SecuritySettingsStrict()
	if serr != nil {
		return true, time.Time{} // an unreadable security section counts as "2FA required"
	}
	var due time.Time
	req, rerr := s.mfaRequirementForRole(ctx, userID, tid, baseRole, sec)
	if rerr != nil {
		return true, time.Time{} // an unreadable floor or privilege lookup counts as required
	}
	if req.Required {
		if req.ByOrganization || !time.Now().Before(req.DueAt) {
			return true, time.Time{}
		}
		due = req.DueAt
	}
	if needs, _ := s.memberPolicyNeedsSecondFactor(ctx, tid, userID, sec); needs {
		return true, time.Time{} // a lookup error also answers "needed"
	}
	return false, due
}

// SessionMFAChallenge issues the second-factor challenge for a signed-in
// person whose session cannot open an organization (ErrMFAEnrollmentRequired),
// for example right after accepting an invitation or when a token refresh is
// refused. The caller proves the session with its refresh token, exactly as
// AcceptInvitationWithRefreshToken does; the token is not spent. A user without an enabled factor gets an enrollment challenge, a
// user who has one gets a verify challenge. Enrollment needs a recent sign-in
// (sessionEnrollFreshness, else ErrReauthRequired); a verify challenge does
// not. A session issued by an organization's own identity provider may only
// verify (organizationSessionChallenge); a social sign-in may do both.
func (s *AuthService) SessionMFAChallenge(ctx context.Context, refreshToken, ip, ua string) (*MFAChallengeInfo, error) {
	if !s.mfaEnabled() {
		return nil, ErrMFAUnavailable
	}
	claims, err := s.tokenGenerator.ValidateRefreshToken(refreshToken)
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}
	stored, err := s.refreshTokenRepo.GetByTokenHash(ctx, sessiondom.HashToken(refreshToken))
	if err != nil {
		if errors.Is(err, sessiondom.ErrRefreshTokenNotFound) {
			return nil, sessiondom.ErrRefreshTokenNotFound
		}
		return nil, fmt.Errorf("failed to get refresh token: %w", err)
	}
	if stored.IsUsed() {
		s.onRefreshTokenReuse(ctx, stored)
		return nil, sessiondom.ErrRefreshTokenRevoked
	}
	if !stored.IsValid() {
		return nil, sessiondom.ErrRefreshTokenRevoked
	}
	sess, err := s.sessionRepo.GetByID(ctx, stored.SessionID())
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}
	if !sess.IsActive() {
		return nil, sessiondom.ErrSessionExpired
	}
	userID, err := shared.IDFromString(claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("invalid user id in token: %w", err)
	}
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}
	if err := s.ownLocked(ctx, u.ID()); err != nil {
		return nil, err
	}
	if !u.IsActive() {
		return nil, ErrAccountSuspended
	}
	if sess.AuthMethod().IsFederated() && !sess.IDPTenantID().IsZero() {
		return s.organizationSessionChallenge(ctx, sess, u, ip, ua)
	}
	// A social sign-in (no issuing organization) is a first factor like a
	// password: it may enroll and verify our second step, which opens a new
	// session that went through it.
	// The in-place step is for social-provider sessions only, named by the
	// account's provider kind rather than by the absence of an issuing
	// organization: a federated session recorded without one (before the
	// issuing organization was stored) of any other account stays refused.
	if sess.AuthMethod().IsFederated() && !isSocialAccount(u) {
		return nil, ErrMFAFederatedSession
	}
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if err != nil && !errors.Is(err, mfa.ErrFactorNotFound) {
		return nil, fmt.Errorf("load mfa factor: %w", err)
	}
	if f != nil && f.Enabled {
		return s.issueMFAChallenge(ctx, u.ID(), mfa.PurposeVerify, ip, ua)
	}
	// Enrollment from the session alone only right after the sign-in: a
	// stolen refresh token must not bind an attacker's authenticator.
	if time.Since(sess.CreatedAt()) > sessionEnrollFreshness {
		return nil, ErrReauthRequired
	}
	return s.issueEnrollChallenge(ctx, u.ID(), s.mfaRequiringOrganizations(ctx, u.ID()), ip, ua)
}

// enforceMFAPolicy is the per-tenant 2FA gate at token mint (ExchangeToken and
// RefreshToken), next to enforceSSOPolicy.
//
//   - A session issued by THIS tenant's own SAML/OIDC provider passes: the
//     tenant chose that IdP, and it owns the second factor. When the tenant
//     turned on "SSO must prove MFA" (SSORequireMFAEvidence), it passes only
//     if the IdP proved a second factor in the signed id_token (amr=mfa) or
//     assertion (a multi-factor AuthnContext).
//   - A password session passes only when the user has 2FA on. The password
//     login verified the code (loginMFAChallenge), and every path that turns
//     a factor on signs out the sessions opened before it
//     (secondFactorTurnedOn), so an enabled factor means this session went
//     through the second step.
//   - Any other federated session (social OAuth, another organization's IdP)
//     never went through our second step, and its IdP is not one this tenant
//     chose, so it is refused whether or not the user has enrolled. The user
//     takes our second step: in place (SessionMFAChallenge, for a social
//     session), or by signing in again — a social or password sign-in asks
//     for the factor, and the session it opens went through it — or signs in
//     through this tenant's IdP.
func (s *AuthService) enforceMFAPolicy(ctx context.Context, sess *sessiondom.Session, userID shared.ID, tenantID string) error {
	if !s.mfaEnabled() {
		return nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	t, err := s.tenantRepo.GetByID(ctx, tid)
	if err != nil {
		return fmt.Errorf("failed to load tenant for 2FA policy: %w", err)
	}
	sec, err := t.SecuritySettingsStrict()
	if err != nil {
		// Fail closed: never mint a token on an unreadable 2FA policy.
		return fmt.Errorf("failed to read 2FA policy: %w", err)
	}
	req, err := s.mfaRequirementFor(ctx, userID, tid, sec)
	if err != nil {
		return err
	}
	if !req.Required {
		return nil
	}
	// Grace: a person covered only by the platform floor is not gated until
	// their due date (the organization's own requirement has no grace).
	if !req.ByOrganization && time.Now().Before(req.DueAt) {
		return nil
	}
	return s.mfaSatisfied(ctx, sess, userID, tid, sec)
}

// mfaSatisfied reports, as an error, whether the session proves what a 2FA
// requirement asks for in the organization.
func (s *AuthService) mfaSatisfied(ctx context.Context, sess *sessiondom.Session, userID, tid shared.ID, sec tenantdom.SecuritySettings) error {
	tenantID := tid.String()
	ownIdP := sess.FederatedFor(tenantID)
	if ownIdP {
		if !sec.SSORequireMFAEvidence || sess.MFAEvidence() {
			return nil
		}
		s.logger.Warn("blocked own-IdP session without MFA evidence from a tenant that requires the IdP to prove 2FA",
			"tenant_id", tid.String(), "user_id", userID.String())
		return ErrSSOMFAEvidenceRequired
	}
	// An external member signed in at their trusted home organization
	// passes only with a proven or attested second factor (RFC-058).
	if fed, mfaOK := s.assuranceAt(ctx, sess, userID, tenantID); fed {
		if mfaOK {
			return nil
		}
		s.logger.Warn("blocked home-organization session without MFA evidence from 2FA-required tenant",
			"tenant_id", tid.String(), "user_id", userID.String())
		return ErrMFAEnrollmentRequired
	}
	if sess.AuthMethod().IsFederated() {
		s.logger.Warn("blocked federated session not issued by this tenant's IdP from 2FA-required tenant",
			"tenant_id", tid.String(), "user_id", userID.String())
		return ErrMFAEnrollmentRequired
	}
	f, err := s.mfaRepo.GetFactor(ctx, userID)
	if err != nil && !errors.Is(err, mfa.ErrFactorNotFound) {
		return fmt.Errorf("failed to load mfa factor: %w", err)
	}
	if f.CountsFor(sess.SecondStepLimited(), tid) {
		return nil
	}
	s.logger.Warn("blocked session without 2FA from 2FA-required tenant",
		"tenant_id", tid.String(), "user_id", userID.String())
	return ErrMFAEnrollmentRequired
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func isPasswordAccount(u *userdom.User) bool {
	return u.AuthProvider() == userdom.AuthProviderLocal && u.PasswordHash() != nil
}

// isSocialAccount reports an account without a password that signs in through
// a social provider (Google, GitHub, personal Microsoft). An organization's
// own identity provider is not one: it owns the second factor.
func isSocialAccount(u *userdom.User) bool {
	if u.PasswordHash() != nil {
		return false
	}
	switch u.AuthProvider() {
	case userdom.AuthProviderGoogle, userdom.AuthProviderGitHub, userdom.AuthProviderMicrosoft:
		return true
	}
	return false
}

func (s *AuthService) mfaUser(ctx context.Context, userID string) (*userdom.User, error) {
	id, err := shared.IDFromString(userID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid user id", shared.ErrValidation)
	}
	u, err := s.userRepo.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}
	return u, nil
}

// first: the account has no active authenticator, and the secret is saved only
// while that stays true.
func (s *AuthService) newPendingSecret(ctx context.Context, u *userdom.User, first bool) (*MFASetup, error) {
	secret, err := totp.GenerateSecret()
	if err != nil {
		return nil, err
	}
	enc, err := s.mfaEncryptor.EncryptString(secret)
	if err != nil {
		return nil, fmt.Errorf("encrypt mfa secret: %w", err)
	}
	if first {
		saved, err := s.mfaRepo.SaveFirstPendingSecret(ctx, u.ID(), enc)
		if err != nil {
			return nil, err
		}
		if !saved {
			return nil, ErrMFAAlreadyEnabled
		}
	} else if err := s.mfaRepo.SavePendingSecret(ctx, u.ID(), enc); err != nil {
		return nil, err
	}
	return s.setupOf(secret, u)
}

func (s *AuthService) setupOf(secret string, u *userdom.User) (*MFASetup, error) {
	token, err := totp.SetupToken(secret)
	if err != nil {
		return nil, err
	}
	return &MFASetup{Secret: secret, OTPAuthURI: totp.URI(secret, s.mfaIssuer, u.Email()), SetupToken: token}, nil
}

// beginSetup answers the secret to scan: the pending one when setupToken proves
// that this browser was already shown it in the last MFASetupTokenTTL, a new one
// otherwise. Never the pending one without that proof: somebody who only knows
// the password could start a setup, read the secret, and wait for the person to
// confirm it. The caller has already checked who is asking; f is their factor
// (nil: none).
func (s *AuthService) beginSetup(ctx context.Context, u *userdom.User, f *mfa.Factor, setupToken string) (*MFASetup, error) {
	if secret, ok := s.pendingSecretShownTo(f, setupToken); ok {
		// Compare-and-set on the stored value: a start or a confirmation that
		// got in between wins, and its secret is not touched.
		renewed, err := s.mfaRepo.RenewPendingSecret(ctx, u.ID(), f.PendingSecretEncrypted)
		if err != nil {
			return nil, err
		}
		if renewed {
			return s.setupOf(secret, u)
		}
	}
	return s.newPendingSecret(ctx, u, f == nil || !f.Enabled)
}

// pendingSecretShownTo returns the pending secret of f when setupToken is its
// token and it was shown recently enough.
func (s *AuthService) pendingSecretShownTo(f *mfa.Factor, setupToken string) (string, bool) {
	if f == nil || setupToken == "" || !f.PendingWithin(MFASetupTokenTTL, time.Now()) {
		return "", false
	}
	secret, err := s.mfaEncryptor.DecryptString(f.PendingSecretEncrypted)
	if err != nil {
		return "", false // unreadable (another key): a new secret replaces it
	}
	return secret, totp.VerifySetupToken(secret, setupToken)
}

// activatePending verifies code against the pending secret and turns 2FA on.
func (s *AuthService) activatePending(ctx context.Context, u *userdom.User, code string) ([]string, error) {
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if err != nil {
		if errors.Is(err, mfa.ErrFactorNotFound) {
			return nil, ErrMFANoPendingSetup
		}
		return nil, err
	}
	if f.Enabled {
		return nil, ErrMFAAlreadyEnabled
	}
	if !f.PendingWithin(mfaFirstSetupWindow, time.Now()) {
		return nil, ErrMFANoPendingSetup
	}
	secret, err := s.mfaEncryptor.DecryptString(f.PendingSecretEncrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt mfa secret: %w", err)
	}
	step, ok := totp.Verify(secret, code, time.Now())
	if !ok {
		return nil, ErrMFACodeInvalid
	}
	codes, hashes, err := s.newRecoveryCodes()
	if err != nil {
		return nil, err
	}
	activated, err := s.mfaRepo.Activate(ctx, u.ID(), f.PendingSecretEncrypted, step, hashes)
	if err != nil {
		return nil, err
	}
	if !activated {
		return nil, ErrMFANoPendingSetup
	}
	return codes, nil
}

// checkTOTP verifies a code against the active secret and records its time
// step; a code from a step already used is rejected (replay).
func (s *AuthService) checkTOTP(ctx context.Context, f *mfa.Factor, code string) (bool, error) {
	out, err := s.verifyTOTP(ctx, f, code)
	return out == totpAccepted, err
}

// totpOutcome is why a TOTP code was accepted or refused.
type totpOutcome int

const (
	totpInvalid  totpOutcome = iota // no secret, or the code matches no step in the window
	totpReplayed                    // the code matches a step already used (or an older one)
	totpAccepted
)

// errTOTPDecrypt: the stored secret could not be decrypted (the encryption
// key changed or the row is damaged). Not the person's fault: it is not a
// refused code and does not count towards the lockout.
var errTOTPDecrypt = errors.New("decrypt mfa secret")

// verifyTOTP is checkTOTP with the reason for a refusal. A code from a step
// already used is totpReplayed; errTOTPDecrypt when the secret is unreadable.
func (s *AuthService) verifyTOTP(ctx context.Context, f *mfa.Factor, code string) (totpOutcome, error) {
	if f.SecretEncrypted == "" {
		return totpInvalid, nil
	}
	secret, err := s.mfaEncryptor.DecryptString(f.SecretEncrypted)
	if err != nil {
		return totpInvalid, fmt.Errorf("%w: %w", errTOTPDecrypt, err)
	}
	step, ok := totp.Verify(secret, normalizeTOTPCode(code), time.Now())
	if !ok {
		return totpInvalid, nil
	}
	advanced, err := s.mfaRepo.AdvanceStep(ctx, f.UserID, step)
	if err != nil {
		return totpInvalid, err
	}
	if !advanced {
		return totpReplayed, nil
	}
	return totpAccepted, nil
}

// checkTOTPOrRecovery accepts either kind of code: a 6-digit value is checked
// as TOTP, anything else as a recovery code. A recovery code is returned, not
// spent: the caller spends it once the try is accepted.
func (s *AuthService) checkTOTPOrRecovery(ctx context.Context, f *mfa.Factor, code string) (bool, *shared.ID, error) {
	if len(normalizeTOTPCode(code)) == totp.Digits && isDigits(normalizeTOTPCode(code)) {
		ok, err := s.checkTOTP(ctx, f, code)
		return ok, nil, err
	}
	id, _, err := s.findRecoveryCode(ctx, f.UserID, code)
	return id != nil, id, err
}

// ownCodeCheck is ownCheck for a code of the person's factor. A recovery code
// is spent only once the try is accepted.
func (s *AuthService) ownCodeCheck(ctx context.Context, f *mfa.Factor, code string) (bool, error) {
	var recovery *shared.ID
	ok, err := s.ownCheck(ctx, f.UserID, userdom.FailedLoginWrongCode, func() (bool, error) {
		ok, id, err := s.checkTOTPOrRecovery(ctx, f, code)
		recovery = id
		return ok, err
	})
	if err != nil || !ok || recovery == nil {
		return ok, err
	}
	return s.mfaRepo.ConsumeRecoveryCode(ctx, f.UserID, *recovery)
}

// findRecoveryCode returns the unused recovery code that matches, or nil.
// remaining is the number of unused codes left once it is spent.
func (s *AuthService) findRecoveryCode(ctx context.Context, userID shared.ID, code string) (id *shared.ID, remaining int, err error) {
	norm := normalizeRecoveryCode(code)
	if len(norm) != recoveryCodeLength {
		return nil, 0, nil
	}
	codes, err := s.mfaRepo.ListUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return nil, 0, err
	}
	for _, c := range codes {
		if s.recoveryHasher.Verify(norm, c.CodeHash) == nil {
			return &c.ID, len(codes) - 1, nil
		}
	}
	return nil, 0, nil
}

// newRecoveryCodes returns RecoveryCodeCount display codes and their hashes.
func (s *AuthService) newRecoveryCodes() (codes, hashes []string, err error) {
	codes = make([]string, 0, mfa.RecoveryCodeCount)
	hashes = make([]string, 0, mfa.RecoveryCodeCount)
	for i := 0; i < mfa.RecoveryCodeCount; i++ {
		raw, err := randomRecoveryCode()
		if err != nil {
			return nil, nil, err
		}
		h, err := s.recoveryHasher.Hash(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("hash recovery code: %w", err)
		}
		codes = append(codes, raw[:5]+"-"+raw[5:])
		hashes = append(hashes, h)
	}
	return codes, hashes, nil
}

func randomRecoveryCode() (string, error) {
	// Rejection sampling keeps every character equally likely.
	const n = len(recoveryCodeAlphabet)
	limit := 256 - (256 % n)
	out := make([]byte, 0, recoveryCodeLength)
	buf := make([]byte, 32)
	for len(out) < recoveryCodeLength {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("generate recovery code: %w", err)
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out = append(out, recoveryCodeAlphabet[int(b)%n])
			if len(out) == recoveryCodeLength {
				break
			}
		}
	}
	return string(out), nil
}

func normalizeRecoveryCode(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	code = strings.ReplaceAll(code, "-", "")
	return strings.ReplaceAll(code, " ", "")
}

// normalizeTOTPCode drops the separators people type or paste ("123 456",
// "123-456").
func normalizeTOTPCode(code string) string {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	return strings.ReplaceAll(code, "-", "")
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// secondFactorTurnedOn is what every path that turns a second factor on does
// next: it signs out every session of the user except `except` (zero ID = all
// of them) and audits the change. A password session opened before the factor
// existed never went through the second step, yet the organization 2FA rule
// (mfaSatisfied) accepts any password session of a user whose factor is on,
// so such a session must not outlive the change.
func (s *AuthService) secondFactorTurnedOn(ctx context.Context, actx auditapp.AuditContext, u *userdom.User, except shared.ID, via string) {
	s.revokeUserSessions(ctx, u.ID(), except)
	s.audit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionAuthMFAEnabled, auditdom.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage("Two-factor authentication enabled; other sessions signed out").
		WithMetadata("via", via).
		WithMetadata("other_sessions_ended", true))
	if s.securityNotifier != nil {
		s.securityNotifier.NotifyMFAEnabled(ctx, u.Email(), u.Name(), actx.ActorIP)
	}
}

func (s *AuthService) audit(ctx context.Context, actx auditapp.AuditContext, ev auditapp.AuditEvent) {
	if s.auditService == nil {
		return
	}
	if err := s.auditService.LogEvent(ctx, actx, ev); err != nil {
		s.logger.Error("failed to write audit event", "action", string(ev.Action), "error", err)
	}
}

// revocationTTL is how long a revoked session id must be remembered: as long
// as an access token minted for it can live, plus clock skew.
func (s *AuthService) revocationTTL() time.Duration {
	return s.config.AccessTokenDuration + time.Minute
}

// revokeUserSessions revokes every active session of the user except
// `except` (zero ID = revoke all), with their refresh tokens, and records the
// ids for immediate access-token rejection.
func (s *AuthService) revokeUserSessions(ctx context.Context, userID, except shared.ID) {
	ctx, cancel := endAccessContext(ctx)
	defer cancel()
	revokeUserSessions(ctx, s.sessionRepo, s.refreshTokenRepo, s.revocations, s.revocationTTL(), userID, except, s.logger.Error)
	s.runSessionsRevokedHook(ctx, userID)
}

// revokeUserSessions does the work behind AuthService.revokeUserSessions.
func revokeUserSessions(
	ctx context.Context,
	sessionRepo sessiondom.Repository,
	refreshTokenRepo sessiondom.RefreshTokenRepository,
	store SessionRevocationStore,
	ttl time.Duration,
	userID, except shared.ID,
	logError func(msg string, args ...any),
) {
	active, err := sessionRepo.GetActiveByUserID(ctx, userID)
	if err != nil {
		logError("failed to list sessions for revocation", "error", err)
	}
	if except.IsZero() {
		if err := sessionRepo.RevokeAllByUserID(ctx, userID); err != nil {
			logError("failed to revoke sessions", "error", err)
		}
		if err := refreshTokenRepo.RevokeByUserID(ctx, userID); err != nil {
			logError("failed to revoke refresh tokens", "error", err)
		}
	} else if err := sessionRepo.RevokeAllByUserIDExcept(ctx, userID, except); err != nil {
		logError("failed to revoke sessions", "error", err)
	}
	for _, sess := range active {
		if !except.IsZero() && sess.ID().Equals(except) {
			continue
		}
		if !except.IsZero() {
			if err := refreshTokenRepo.RevokeBySessionID(ctx, sess.ID()); err != nil {
				logError("failed to revoke refresh tokens for session", "error", err)
			}
		}
		markSessionRevoked(ctx, store, ttl, sess.ID().String(), logError)
	}
}

func markSessionRevoked(ctx context.Context, store SessionRevocationStore, ttl time.Duration, sessionID string, logError func(msg string, args ...any)) {
	if store == nil || sessionID == "" {
		return
	}
	if err := store.MarkSessionRevoked(ctx, sessionID, ttl); err != nil {
		logError("failed to record session revocation", "error", err)
	}
}
