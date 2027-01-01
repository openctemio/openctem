// Package auth implements the application service for the auth bounded context — orchestrates pkg/domain/auth entities and cross-cutting concerns (audit, notifications, RBAC).
package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/app/answerfloor"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/metrics"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/crypto"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	"github.com/openctemio/openctem/server/pkg/domain/signupevent"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/emaildomain"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/password"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// AuthService errors.

var (
	ErrInvalidCredentials   = errors.New("invalid email or password")
	ErrAccountLocked        = errors.New("account is locked due to too many failed attempts")
	ErrAccountSuspended     = errors.New("account is suspended")
	ErrEmailNotVerified     = errors.New("email is not verified")
	ErrRegistrationDisabled = errors.New("registration is disabled")
	// ErrSignupNotAvailable is the one refusal of every sign-up path the
	// sign-up policy does not admit (signup.Admit). The caller has written
	// nothing; the answer is the same whatever the reason.
	ErrSignupNotAvailable = errors.New("sign-up is not available")
	// ErrSignupSSORequired: the address is on a domain whose organization
	// requires its SSO; nothing was written and the person signs in there.
	ErrSignupSSORequired = errors.New("sign-up for this address goes through the organization's single sign-on")
	// ErrEmailNotAuthoritative: a social sign-in presented an e-mail address the
	// provider does not vouch for (a personal Google account on a company
	// address, a GitHub address) and the account is not bound to that provider
	// identity yet. Nothing was written.
	ErrEmailNotAuthoritative = errors.New("EMAIL_NOT_AUTHORITATIVE: this provider cannot prove ownership of this email address; sign in with your password (or ask an administrator) and link the provider afterwards")
	// ErrTeamURLNotAvailable: the organization URL (slug) cannot be used,
	// whether another organization has it or it is reserved.
	ErrTeamURLNotAvailable = fmt.Errorf("%w: this team URL is not available; choose another", shared.ErrConflict)
	// ErrTenantCreationDisabled: the admin_only sign-up policy is in force, so only the
	// platform administrator creates organizations (RFC-022).
	ErrTenantCreationDisabled   = errors.New("organization creation is reserved for the application administrator")
	ErrEmailAlreadyExists       = errors.New("email already exists")
	ErrInvalidResetToken        = errors.New("invalid or expired reset token")
	ErrInvalidVerificationToken = errors.New("invalid or expired verification token")
	ErrPasswordMismatch         = errors.New("current password is incorrect")
	ErrSessionLimitReached      = errors.New("maximum number of active sessions reached")
	ErrTenantAccessDenied       = errors.New("user does not have access to this tenant")
	ErrTenantRequired           = errors.New("tenant_id is required")
	// ErrSSORequired is returned when an SSO-enforced tenant refuses a
	// password-authenticated session at the tenant-selection / token-mint gate.
	// The tenant OWNER is exempt (break-glass), and federated (SSO/SAML) sessions
	// always pass — so the SSO login path itself is never blocked.
	ErrSSORequired = errors.New("this organization requires SSO sign-in")
)

// ssoEnforcementDenied is the pure decision for the per-tenant SSO-enforcement
// gate, factored out so it can be unit-tested exhaustively without any repo
// wiring. It returns true when access MUST be denied.
//
// method is the session's method AS SEEN BY THIS TENANT
// (Session.AuthMethodFor): federated only when the tenant's own identity
// provider issued the session, password otherwise.
//
// Rules (fail-closed, but break-glass-safe):
//   - Sessions issued by this tenant's own IdP pass — an SSO-enforced tenant
//     must admit the very login method it requires. → never denied. A session
//     from another organization's IdP or from social OAuth arrives here as
//     password and is handled like one.
//   - The tenant OWNER is the break-glass exception and can always password-login
//     so enabling enforcement can never lock every administrator out. → never
//     denied.
//   - Any other (non-owner) session that is NOT federated is denied IFF the
//     tenant enforces SSO.
func ssoEnforcementDenied(method sessiondom.AuthMethod, role string, ssoEnforced bool) bool {
	if !ssoEnforced {
		return false
	}
	if method.IsFederated() {
		return false
	}
	if role == string(tenantdom.RoleOwner) {
		return false // break-glass: owner always retains password access
	}
	return true
}

// AuthService handles authentication operations.
type AuthService struct {
	// presets applies the starting set picked when an organization is
	// created (optional).
	presets ModulePresetApplier
	// signups records sign-up events for the platform console (optional).
	signups signupevent.Recorder
	// refused notes refused sign-ins that leave nothing on an account
	// (refused_sign_in.go, optional).
	refused refusedsignin.Recorder
	// personalOrgs makes the personal organization at sign-up (optional).
	personalOrgs *PersonalOrganizations
	// orgGate refuses a token for a suspended organization
	// (docs/architecture/organization-suspension.md). nil admits all
	// (tests and tools without the gate).
	orgGate tenantdom.AccessGate
	// selfServiceLimits gives a self-service organization the instance's
	// self-service default limits (none unless an operator set some).
	selfServiceLimits SelfServiceLimits
	// onSignIn runs after a sign-in created a session (signin_hook.go).
	onSignIn SignInHook
	// sessionsRevoked runs after the account's sessions were revoked for a
	// credential change (sessions_revoked_hook.go).
	sessionsRevoked SessionsRevokedHooks
	// mfaAccess finds access that does not meet a two-factor rule.
	mfaAccess mfa.AccessRepository
	// mfaPeople lists the people a two-factor rule can cover.
	mfaPeople mfa.PeopleRepository
	// signupPolicy decides who may create an organization (the console
	// sign-up setting). Nil: SIGNUP_MODE from the config.
	signupPolicy signupdom.PolicySource
	// signupDomains answers the sign-up policy of an address's claimed
	// domain (sso_required, joinable, block new organizations). Nil: none.
	signupDomains signupdom.DomainPolicySource

	// addressHolder tells whether the inviting organization holds the invitee
	// address's domain; nil means no organization does.
	addressHolder AddressHolder

	userRepo         userdom.SignInAccounts
	sessionRepo      sessiondom.Repository
	refreshTokenRepo sessiondom.RefreshTokenRepository
	tenantRepo       tenantdom.Repository
	// mfaFloor is the platform two-factor floor and privilege resolves who
	// is an administrator by effective grants (SetMFAFloor).
	mfaFloor       MFAFloorSource
	privilege      PrivilegeSource
	passwordHasher *password.Hasher
	// answers is the shortest time of a refused sign-in and of a sign-up.
	answers *answerfloor.Floor
	// signInKey signs known-browser cookies and hashes places.
	signInKey []byte
	// dummyHash is a hash of a random secret, made once with passwordHasher
	// (same algorithm and cost as real passwords), for the constant-time
	// paths: see dummyPasswordHash.
	dummyHash      string
	dummyHashOnce  sync.Once
	tokenGenerator *jwt.Generator
	config         config.AuthConfig
	logger         *logger.Logger
	breakGlassGate BreakGlassGate
	auditService   *auditapp.AuditService
	roleService    *accesscontrol.RoleService // Optional: for database-driven role permissions
	// grants overrides roleService for the effective-privilege checks (tests).
	grants interface {
		HoldsAboveMember(ctx context.Context, tenantID, userID string) (bool, error)
	}
	smtpChecker SMTPAvailabilityCheck // Optional: enables smart email verification
	// permVersionSvc, when set, stamps issued tenant-scoped access tokens with
	// the user's current permission version so the permission-sync middleware
	// can reject stale tokens after a role revocation/demotion (AUTHZ-3).
	permVersionSvc *accesscontrol.PermissionVersionService

	// Two-factor authentication (see mfa.go). nil mfaRepo = 2FA off.
	mfaRepo          mfa.Repository
	companyFactors   mfa.CompanyRepository
	mfaEncryptor     crypto.Encryptor
	mfaIssuer        string
	recoveryHasher   *password.Hasher
	securityNotifier SecurityNotifier
	// breakGlass is told when an owner uses break-glass (nil: audit only).
	breakGlass BreakGlassNotifier
	// revocations records revoked session ids so their access tokens stop
	// working immediately (nil = they expire naturally).
	revocations SessionRevocationStore
	// invitationAcceptor accepts an invitation for the refresh-token path
	// (TenantService.AcceptInvitation), so both acceptance paths apply the
	// same rules.
	invitationAcceptor InvitationAcceptor
	// Home-realm sign-in for external members (home_realm.go, RFC-058).
	homeTrusts TrustLookup
	homeOwners HomeDomainOwnerLookup
	// lapsedDomains refuses email-only password resets on a domain whose
	// verified owner lost it (RFC-058).
	lapsedDomains LapsedDomainChecker
	// orgSignIns and platformAdmins decide whether an account's sign-in is
	// managed by an organization's SSO (managed_sign_in.go).
	orgSignIns     OrganizationSignInStore
	platformAdmins PlatformAdminLookup
	// An owner who signs in only through the company (company_factor.go).
	identities   IdentityLister
	setupMailer  SetupCodeMailer
	ownerNotices SSOChangeInAppNotifier
	ownerLister  SAMLCertOwners
}

// LapsedDomainChecker reports whether an email domain was verified for SSO by
// an organization that lost it and nobody holds it now.
type LapsedDomainChecker interface {
	IsLapsedSSODomain(ctx context.Context, domain string) (bool, error)
}

// SetLapsedDomainChecker wires the lapsed-domain rule for password resets.
func (s *AuthService) SetLapsedDomainChecker(c LapsedDomainChecker) { s.lapsedDomains = c }

// InvitationAcceptor accepts an invitation for a signed-in user and returns
// the new membership (TenantService.AcceptInvitation): who may be invited,
// the invitee's classification, the inviter's authority now, seats, the role
// grant and the audit.
type InvitationAcceptor interface {
	AcceptInvitation(ctx context.Context, token string, userID shared.ID, userEmail string, actx auditapp.AuditContext) (*tenantdom.Membership, error)
}

// SetInvitationAcceptor wires invitation acceptance for the refresh-token path.
func (s *AuthService) SetInvitationAcceptor(a InvitationAcceptor) { s.invitationAcceptor = a }

// SMTPAvailabilityCheck reports whether outbound email is available, either via
// the system SMTP config or for a specific tenant. Used by smart email
// verification to skip verification when no email channel exists.
type SMTPAvailabilityCheck interface {
	// HasSystemSMTP returns true if the platform has system-wide SMTP configured.
	HasSystemSMTP() bool
	// HasTenantSMTP returns true if the given tenant has a custom SMTP integration.
	// tenantID may be empty for self-registration (no tenant context yet).
	HasTenantSMTP(ctx context.Context, tenantID string) bool
}

// NewAuthService creates a new AuthService.
func NewAuthService(
	userRepo userdom.SignInAccounts,
	sessionRepo sessiondom.Repository,
	refreshTokenRepo sessiondom.RefreshTokenRepository,
	tenantRepo tenantdom.Repository,
	auditService *auditapp.AuditService,
	cfg config.AuthConfig,
	log *logger.Logger,
) *AuthService {
	// Create password hasher with policy from config
	hasher := password.New(password.WithPolicy(password.Policy{
		MinLength:      cfg.PasswordMinLength,
		RequireUpper:   cfg.PasswordRequireUpper,
		RequireLower:   cfg.PasswordRequireLower,
		RequireNumber:  cfg.PasswordRequireNumber,
		RequireSpecial: cfg.PasswordRequireSpecial,
	}))

	// Create token generator
	tokenGen := jwt.NewGenerator(jwt.TokenConfig{
		Secret:               cfg.JWTSecret,
		Issuer:               cfg.JWTIssuer,
		AccessTokenDuration:  cfg.AccessTokenDuration,
		RefreshTokenDuration: cfg.RefreshTokenDuration,
	})

	return &AuthService{
		userRepo:         userRepo,
		sessionRepo:      sessionRepo,
		refreshTokenRepo: refreshTokenRepo,
		tenantRepo:       tenantRepo,
		passwordHasher:   hasher,
		answers:          answerfloor.New(answerfloor.SignIn),
		signInKey:        signInKey(cfg.JWTSecret),
		tokenGenerator:   tokenGen,
		config:           cfg,
		logger:           log.With("service", "auth"),
		auditService:     auditService,
	}
}

// SetRoleService sets the role service for database-driven permissions.
// When set, the auth service will fetch permissions from the database
// instead of using hardcoded role-permission mappings.
func (s *AuthService) SetRoleService(roleService *accesscontrol.RoleService) {
	s.roleService = roleService
}

// SetPermissionVersionService wires the permission version service so issued
// tenant-scoped access tokens carry the user's current permission version.
// Without it, tokens carry version 0 and the stale-permission check in the
// permission-sync middleware never fires (AUTHZ-3).
func (s *AuthService) SetPermissionVersionService(svc *accesscontrol.PermissionVersionService) {
	s.permVersionSvc = svc
}

// currentPermVersion returns the user's current permission version for the
// tenant, initializing the Redis key to 1 if it does not yet exist so that a
// later Increment produces a detectable mismatch. Returns 0 when no version
// service is wired (the middleware then treats the token as never-stale).
func (s *AuthService) currentPermVersion(ctx context.Context, tenantID, userID string) int {
	if s.permVersionSvc == nil {
		return 0
	}
	return s.permVersionSvc.EnsureVersion(ctx, tenantID, userID)
}

// SetSMTPChecker injects the SMTP availability checker used for smart email
// verification (auto mode). If not set, the service falls back to the
// global RequireEmailVerification flag from config.
func (s *AuthService) SetSMTPChecker(checker SMTPAvailabilityCheck) {
	s.smtpChecker = checker
}

// shouldRequireEmailVerificationForUser is the login-time variant. Whether an
// address is verified is a property of the account, not of one organization,
// so the answer here is the platform rule alone: an organization setting can
// neither lower it (an unverified account would walk into every other
// organization it belongs to) nor raise it for the other organizations the
// account belongs to. An organization that wants verified members enforces it
// at its own entry (enforceEmailVerificationPolicy).
func (s *AuthService) shouldRequireEmailVerificationForUser(ctx context.Context, userID shared.ID) bool {
	if s.tenantRepo == nil {
		return s.shouldRequireEmailVerification(ctx, "")
	}
	memberships, err := s.tenantRepo.GetUserMemberships(ctx, userID)
	if err != nil || len(memberships) == 0 {
		return s.shouldRequireEmailVerification(ctx, "")
	}
	// SMTP availability may depend on the organization (its own mail relay),
	// so the first membership still decides that part; its verification
	// mode is not read.
	return s.shouldRequireEmailVerificationPlatform(ctx, memberships[0].TenantID)
}

// enforceEmailVerificationPolicy refuses to mint a token for an organization
// that requires verified email ("always") while the account's address is not
// verified. The requirement applies to entering that organization only.
func (s *AuthService) enforceEmailVerificationPolicy(ctx context.Context, u *userdom.User, tenantID string) error {
	if u.EmailVerified() {
		return nil
	}
	if s.tenantRepo == nil {
		return nil
	}
	// Fail closed: an unverified account whose organization cannot be read
	// (bad id, lookup error) gets no token, rather than being let in because
	// the "always" requirement could not be seen.
	mode, ok := s.lookupTenantVerificationMode(ctx, tenantID)
	if !ok || mode == tenantdom.EmailVerificationAlways {
		return ErrEmailNotVerified
	}
	return nil
}

// shouldRequireEmailVerification returns true if a newly registered user in
// the given tenant should be required to verify their email before login.
//
// Resolution order:
//  1. Tenant setting (if tenantID provided AND setting is "always" or "never")
//  2. No tenant under a domain or open ceiling (SIGNUP_MODE): always. One
//     organization's setting never decides platform-wide sign-up (there is
//     no "the only organization is the default" rule).
//  3. SMTP availability (auto mode; the disabled ceiling only, where only
//     invited and administrator-created accounts exist):
//     - tenant SMTP configured → require verification
//     - system SMTP configured → require verification
//     - no SMTP at all → SKIP verification (graceful, no chicken-and-egg)
//  4. Global env config (if smtpChecker not wired) → fallback
func (s *AuthService) shouldRequireEmailVerification(ctx context.Context, tenantID string) bool {
	// 1. Per-tenant override (highest priority)
	if tenantID != "" && s.tenantRepo != nil {
		if mode, ok := s.lookupTenantVerificationMode(ctx, tenantID); ok {
			if mode == tenantdom.EmailVerificationAlways {
				return true
			}
			// Auto, empty and the retired "never" fall through to the SMTP
			// check: no organization setting skips verification.
		}
	}

	return s.shouldRequireEmailVerificationPlatform(ctx, tenantID)
}

// shouldRequireEmailVerificationPlatform is the platform rule alone (the
// organization's own mail relay counts, its verification mode does not).
func (s *AuthService) shouldRequireEmailVerificationPlatform(ctx context.Context, tenantID string) bool {
	// 2. A deployment that allows public sign-up (SIGNUP_MODE=domain or open)
	// verifies every account that is not tied to an organization: missing
	// SMTP never skips it there (start-up refuses that configuration, and
	// sign-up closes at run time without e-mail).
	if tenantID == "" && s.config.PublicSignup() {
		return true
	}

	// 3. Smart auto-detection via SMTP availability
	if s.smtpChecker != nil {
		if tenantID != "" && s.smtpChecker.HasTenantSMTP(ctx, tenantID) {
			return true
		}
		if s.smtpChecker.HasSystemSMTP() {
			return true
		}
		// No SMTP anywhere → skip (the verification email cannot be delivered)
		s.logger.Info("email verification skipped: no SMTP configured",
			"tenant_id", tenantID)
		return false
	}

	// 4. Fallback to global env config
	return s.config.RequireEmailVerification
}

// selfRegistrationMustVerify decides verification for an account created by
// self-registration (no invitation for this address). Under a domain or open
// ceiling it is always verified: an organization's email_verification_mode
// governs only the accounts invited into that organization, never public
// sign-up, and a token for another address does not make its organization's
// setting apply. Under the disabled ceiling the platform rule applies.
func (s *AuthService) selfRegistrationMustVerify(ctx context.Context, invitationTenantID string) bool {
	if s.config.PublicSignup() {
		return true
	}
	return s.shouldRequireEmailVerification(ctx, invitationTenantID)
}

// lookupTenantVerificationMode resolves a tenant id to its
// EmailVerificationMode setting. Returns false if the tenant id is
// invalid or the lookup fails — callers should treat that as "no
// override" and continue to the next resolution step.
func (s *AuthService) lookupTenantVerificationMode(
	ctx context.Context, tenantID string,
) (tenantdom.EmailVerificationMode, bool) {
	if tenantID == "" || s.tenantRepo == nil {
		return "", false
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return "", false
	}
	t, err := s.tenantRepo.GetByID(ctx, tid)
	if err != nil || t == nil {
		return "", false
	}
	return t.TypedSettings().Security.EmailVerificationMode, true
}

// RegisterInput represents the input for user registration.
type RegisterInput struct {
	Email    string `json:"email" validate:"required,email,max=255"`
	Password string `json:"password" validate:"required,min=8,max=128"`
	Name     string `json:"name" validate:"required,max=255"`
	// InvitationToken is optional: when a user registers via an
	// invitation link, the client passes the token here so the register
	// flow can resolve the target tenant and apply that tenant's email
	// verification rule (instead of the platform default). The token
	// itself is NOT consumed here — invitation acceptance still happens
	// in a separate POST /invitations/{token}/accept call.
	InvitationToken string `json:"invitation_token,omitempty"`
}

// RegisterResult represents the result of registration.
type RegisterResult struct {
	User                 *userdom.User
	VerificationToken    string // Only returned if email verification is required
	RequiresVerification bool
	EmailExisted         bool // Set to true if email already exists (for anti-enumeration)
	// ExistingUnverified: the email belongs to a password account that never
	// verified its address. The caller emails that address a set-password
	// link (forgot-password), which verifies the address and replaces any
	// password chosen before, so whoever registered first cannot keep the
	// account (pre-hijacking). Never set for a new email.
	ExistingUnverified bool
}

// Register creates a new local user account.
// Security note: To prevent email enumeration attacks, this method returns
// a success result even if the email already exists. The caller should always
// display a generic "check your email" message regardless of the result.
//
// A sign-up answers no sooner than the floor after its password was hashed,
// for a new and an existing address alike (answerfloor).
func (s *AuthService) Register(ctx context.Context, input RegisterInput) (*RegisterResult, error) {
	result, checked, err := s.register(ctx, input)
	s.answers.Hold(ctx, checked)
	return result, err
}

// register is Register without the wait. checked is when the password was
// hashed, zero when it was not.
func (s *AuthService) register(ctx context.Context, input RegisterInput) (result *RegisterResult, checked time.Time, err error) {
	// Normalize email
	email := strings.TrimSpace(strings.ToLower(input.Email))

	// An invitation is the one way to self-create an account when public
	// registration is off (the default): the invitee proves they hold a
	// pending invitation addressed to this exact email. Anything else, including
	// an unknown, expired or mismatched token, gets the same generic refusal so
	// the response says nothing about the token.
	invitationTenantID, invited := s.pendingInvitationFor(ctx, input.InvitationToken, email)
	facts, err := signupdom.FactsForEmail(ctx, s.signupDomains, email)
	if err != nil {
		// A claimed domain's sso_required cannot be checked: refuse.
		s.logger.Warn("domain sign-up policy unreadable; sign-up refused", "error", err)
		return nil, checked, ErrSignupNotAvailable
	}
	outcome := signupdom.Admit(s.signupPolicyNow(ctx), facts.Apply(signupdom.Identity{
		Intent: signupdom.IntentAccount, InvitedPending: invited, DisposableEmail: disposableEmail(email),
	}))
	switch outcome {
	case signupdom.OutcomeSSORequired:
		return nil, checked, ErrSignupSSORequired
	case signupdom.OutcomeNotSetUp:
		return nil, checked, ErrSignupNotAvailable
	}

	// A name the database cannot store would fail only for a new address.
	name := strings.TrimSpace(input.Name)
	if !safetext.IsOneLine(input.Name) {
		return nil, checked, fmt.Errorf("%w: the name must not contain control characters", shared.ErrValidation)
	}

	// SECURITY (anti-enumeration): everything that shapes the answer is
	// decided before the account lookup, the same way for a new and an
	// existing email: the password policy (a weak password is refused for
	// both) and the verification rule a new account would get.
	if err := s.passwordHasher.Validate(input.Password); err != nil {
		return nil, checked, fmt.Errorf("password validation failed: %w", err)
	}
	var requireVerification bool
	if invited {
		requireVerification = s.invitedMustVerify(ctx, invitationTenantID, email)
	} else {
		requireVerification = s.selfRegistrationMustVerify(ctx, invitationTenantID)
	}

	// Check if email already exists
	// Security: Return success-like result to prevent email enumeration
	existingUser, err := s.userRepo.GetByEmail(ctx, email)
	if err == nil && existingUser != nil {
		s.logger.Info("registration attempt for existing email", "email", logger.SanitizeValue(email))
		// Constant-time defense: do exactly the hashing the real registration
		// path does, so account existence cannot be inferred from response
		// latency (AUTHZ-6). Not Verify: it compares twice for some passwords.
		_, _ = s.passwordHasher.Hash(input.Password)
		checked = s.answers.Now()
		// Return a fake successful result to prevent email enumeration
		// The UI should always show "Check your email for verification"
		return &RegisterResult{
			User:                 nil, // Signal to handler that no actual registration happened
			VerificationToken:    "",
			RequiresVerification: requireVerification,
			EmailExisted:         true, // New field to indicate this case
			ExistingUnverified: existingUser.AuthProvider() == userdom.AuthProviderLocal &&
				existingUser.PasswordHash() != nil && !existingUser.EmailVerified(),
		}, checked, nil
	}
	if err != nil && !shared.IsNotFound(err) {
		return nil, checked, fmt.Errorf("failed to check email: %w", err)
	}

	// Hash password
	passwordHash, err := s.passwordHasher.Hash(input.Password)
	if err != nil {
		return nil, checked, fmt.Errorf("failed to hash password: %w", err)
	}

	checked = s.answers.Now()

	// Create user
	newUser, err := userdom.NewLocalUser(email, name, passwordHash)
	if err != nil {
		return nil, checked, fmt.Errorf("failed to create user: %w", err)
	}

	// Email verification: an invitation token proves only that its holder may
	// join the inviting organization. The inviter sees the raw token, so it is
	// never proof of the mailbox: an invited registration is verified at once
	// only when the inviting organization holds the address's domain (see
	// invitedMustVerify). The token is NOT consumed here; acceptance is a
	// separate POST /invitations/{token}/accept. requireVerification was
	// decided above.

	var verificationToken string
	if requireVerification {
		token, err := password.GenerateVerificationToken()
		if err != nil {
			return nil, checked, fmt.Errorf("failed to generate verification token: %w", err)
		}
		verificationToken = token
		expiresAt := time.Now().Add(s.config.EmailVerificationDuration)
		// Store only the hash at rest; the raw token is emailed to the user.
		newUser.SetEmailVerificationToken(crypto.HashToken(token), expiresAt)
	} else {
		// Auto-verify email if verification not required
		// (e.g., no SMTP configured — sending verification email is impossible)
		newUser.VerifyEmail()
	}

	// Save user
	if err := s.userRepo.Create(ctx, newUser); err != nil {
		if shared.IsAlreadyExists(err) {
			// Another sign-up made the account since the lookup: the answer
			// for an existing address. ExistingUnverified stays false, because
			// that sign-up already sends its mail.
			return &RegisterResult{RequiresVerification: requireVerification, EmailExisted: true}, checked, nil
		}
		return nil, checked, fmt.Errorf("failed to create user: %w", err)
	}

	s.logger.Info("user registered", "user_id", newUser.ID().String())
	source := signupevent.SourcePassword
	if invited {
		source = signupevent.SourceInvitation
	}
	recordSignup(ctx, s.signups, signupevent.Event{Kind: signupevent.KindAccountCreated, Source: source, Email: email, UserID: newUser.ID()})
	// A self-service sign-up may get its own organization once its address
	// is verified (made at that sign-in).
	s.personalOrgs.Reserve(ctx, newUser.ID(), outcome)

	// Log audit event
	actx := auditapp.AuditContext{
		ActorEmail: email,
		ActorIP:    "", // Not available in RegisterInput, would need context or expansion
		UserAgent:  "",
	}
	if err := s.auditService.LogUserRegistered(ctx, actx, newUser.ID().String(), email); err != nil {
		s.logger.Error("failed to log user registration", "error", err)
	}

	return &RegisterResult{
		User:                 newUser,
		VerificationToken:    verificationToken,
		RequiresVerification: requireVerification,
	}, checked, nil
}

// AddressHolder answers whether an organization has verified the domain of an
// e-mail address (the rule that lets an organization create accounts directly).
type AddressHolder interface {
	HeldBy(ctx context.Context, tenantID shared.ID, email string) (bool, error)
}

// SetAddressHolder wires the domain-holder check used to decide whether an
// invitation may vouch for the address it names.
func (s *AuthService) SetAddressHolder(h AddressHolder) { s.addressHolder = h }

// invitedMustVerify decides verification for an account registered with an
// invitation token. The token is held by the inviter (the create response and
// the organization's mail relay both carry it), so it never proves the
// mailbox: another organization's pending invitation for the same address
// would otherwise be offered to an account its inviter created. Only an
// organization that verified the address's domain may vouch for the address;
// every other invited registration is verified by a mail link sent by the
// platform, whatever the inviting organization's own verification setting.
// The one exception is a platform that cannot deliver mail at all.
func (s *AuthService) invitedMustVerify(ctx context.Context, invitationTenantID, email string) bool {
	if s.addressHolder != nil {
		if tid, err := shared.IDFromString(invitationTenantID); err == nil {
			if held, herr := s.addressHolder.HeldBy(ctx, tid, email); herr == nil && held {
				return false
			}
		}
	}
	if mode, ok := s.lookupTenantVerificationMode(ctx, invitationTenantID); ok && mode == tenantdom.EmailVerificationAlways {
		return true
	}
	return s.selfRegistrationMustVerify(ctx, "")
}

// pendingInvitationFor resolves an invitation token supplied at registration.
// It returns the invitation's tenant id (for the email-verification rule) and
// whether it is a pending invitation addressed to email whose organization
// admits that email domain. A missing or invalid token returns ("", false).
func (s *AuthService) pendingInvitationFor(ctx context.Context, token, email string) (string, bool) {
	if token == "" || s.tenantRepo == nil {
		return "", false
	}
	inv, err := s.tenantRepo.GetInvitationByToken(ctx, crypto.HashToken(token))
	if err != nil || inv == nil {
		return "", false
	}
	tenantID := inv.TenantID().String()
	if !inv.IsPending() || !strings.EqualFold(inv.Email(), email) {
		return tenantID, false
	}
	t, err := s.tenantRepo.GetByID(ctx, inv.TenantID())
	if err != nil || !t.TypedSettings().Security.EmailDomainAllowed(email) {
		return tenantID, false
	}
	return tenantID, true
}

// LoginInput represents the input for login.
type LoginInput struct {
	Email     string `json:"email" validate:"required,email"`
	Password  string `json:"password" validate:"required"`
	IPAddress string `json:"-"`
	UserAgent string `json:"-"`
	// DeviceToken is the known-browser cookie, empty without one.
	DeviceToken string `json:"-"`
}

// TenantMembershipInfo represents a tenant membership for API responses.
type TenantMembershipInfo struct {
	TenantID   string `json:"tenant_id"`
	TenantSlug string `json:"tenant_slug"`
	TenantName string `json:"tenant_name"`
	Role       string `json:"role"`
	// OrganizationSuspended: the organization is suspended by a platform
	// administrator; the client shows tenant.MessageOrganizationSuspended.
	OrganizationSuspended bool `json:"organization_suspended,omitempty"`
	// DeletionDueAt: the organization is scheduled for deletion at this time;
	// an owner may still cancel.
	DeletionDueAt *time.Time `json:"deletion_due_at,omitempty"`
}

// LoginResult represents the result of login.
// Returns a global refresh token and list of tenant memberships.
// Client must call ExchangeToken to get a tenant-scoped access token.
type LoginResult struct {
	User         *userdom.User
	RefreshToken string // Global refresh token (no tenant context)
	ExpiresAt    time.Time
	SessionID    string
	Tenants      []TenantMembershipInfo // Active tenants user can access
	// SuspendedTenants lists tenants where this user has a suspended
	// membership. The user has zero access to these tenants — the field
	// exists purely so the UI can show "your access to {name} is
	// suspended" instead of bouncing the user to /onboarding/create-team
	// when they have no active memberships.
	SuspendedTenants []TenantMembershipInfo
	// MFAChallenge is set (and every other field except User is empty) when
	// the password was correct but a second step is required: no session or
	// refresh token exists yet. See VerifyMFALogin and the enrollment steps.
	MFAChallenge *MFAChallengeInfo
	// DeviceToken is the known-browser cookie to set after a completed
	// sign-in; empty while a second step is pending.
	DeviceToken string
}

// authenticatePassword checks an email and password the way every password
// sign-in does: the same cost whether the account exists or not, the password
// checked before the account state is revealed, a wrong password counted
// toward the lockout and audited. It returns the user only when the password
// is right and the account may sign in; it opens no session. The try is
// counted where it comes from (browser is the known-browser cookie).
//
// checked is when the password check ended. The caller answers every refusal,
// this function's and its own later ones, through refuseSignIn with it.
func (s *AuthService) authenticatePassword(ctx context.Context, rawEmail, password, ipAddress, userAgent, browser string) (u *userdom.User, place signInPlace, checked time.Time, err error) {
	// Normalize email
	email := strings.TrimSpace(strings.ToLower(rawEmail))

	// Get user by email
	u, err = s.userRepo.GetByEmailForAuth(ctx, email)
	if err != nil {
		if shared.IsNotFound(err) {
			// Constant-time defense: run a dummy bcrypt verify so the
			// user-not-found path costs the same as a real (wrong-password)
			// login, preventing account enumeration via response timing.
			_ = s.passwordHasher.Verify(password, s.dummyPasswordHash())
			checked = s.answers.Now()
			s.countUnknown(ctx, ipAddress, browser)
			s.logRefusedSignIn(refusedUnknownAccount, nil)
			recordRefused(ctx, s.refused, email, refusedsignin.PasswordNoLocalPassword)
			return nil, place, checked, ErrInvalidCredentials
		}
		return nil, place, checked, fmt.Errorf("failed to get user: %w", err)
	}

	// The password is checked BEFORE the account state is revealed: answering
	// "locked" or "suspended" to any password would tell an unauthenticated
	// caller that the email has an account and what state it is in. Only the
	// password holder learns why a correct password was refused.
	passwordHash := u.PasswordHash()
	if u.AuthProvider() != userdom.AuthProviderLocal || passwordHash == nil {
		_ = s.passwordHasher.Verify(password, s.dummyPasswordHash())
		checked = s.answers.Now()
		s.countUnknown(ctx, ipAddress, browser)
		s.logRefusedSignIn(refusedNoPassword, u)
		recordRefused(ctx, s.refused, email, refusedsignin.PasswordNoLocalPassword)
		return nil, place, checked, ErrInvalidCredentials
	}
	// A paused place gives the wrong-password answer to every password, the
	// right one included: answering "locked" only to the right password told
	// a guesser which guess was right. A try during the pause counts nothing.
	// The try is counted and judged in one step after the hash check, so of
	// tries made at once no more than the limit are answered as checked.
	verifyErr := s.passwordHasher.Verify(password, *passwordHash)
	checked = s.answers.Now()
	allowed := false
	place, perr := s.placeOf(ctx, u.ID(), ipAddress, browser)
	if perr != nil {
		s.logger.Error("sign-in could not be placed; refused", "error", logger.SanitizeError(perr))
	} else {
		allowed = s.trySignIn(ctx, u.ID(), place, verifyErr == nil, userdom.FailedLoginWrongPassword)
	}
	if verifyErr != nil || !allowed {
		reason, code := "invalid credentials", userdom.FailedLoginWrongPassword
		if !allowed {
			reason, code = "account locked", refusedAccountLocked
		}
		s.logRefusedSignIn(code, u)
		actx := auditapp.AuditContext{
			ActorEmail: email,
			ActorIP:    ipAddress,
			UserAgent:  userAgent,
		}
		if err := s.auditService.LogAuthFailed(ctx, actx, reason); err != nil {
			s.logger.Warn("audit event was not recorded", "action", "auth.failed", "error", logger.SanitizeError(err))
		}

		return nil, place, checked, ErrInvalidCredentials
	}

	// Correct password within the limit: now the account state may be stated.
	if !u.IsActive() {
		return nil, place, checked, ErrAccountSuspended
	}

	return u, place, checked, nil
}

// countUnknown does the counting work of a try on no account, or on one
// without a password: the same statements, nothing written.
func (s *AuthService) countUnknown(ctx context.Context, ipAddress, browser string) {
	p, err := s.placeOf(ctx, shared.ID{}, ipAddress, browser)
	if err != nil {
		s.logger.Error("sign-in could not be placed", "error", logger.SanitizeError(err))
		return
	}
	s.trySignIn(ctx, shared.ID{}, p, false, userdom.FailedLoginWrongPassword)
}

// VerifyConsolePassword is the platform console's own first factor (RFC-022
// revision 20): the account's password, checked like a sign-in (limits,
// enumeration-safe), without opening a /login session or asking the
// account's own second factor; the console asks its own next. It records no
// completed sign-in: the console does that with RecordConsoleSignIn once its
// own session exists.
func (s *AuthService) VerifyConsolePassword(ctx context.Context, email, password, ipAddress, userAgent, browser string) (*userdom.User, error) {
	u, _, checked, err := s.authenticatePassword(ctx, email, password, ipAddress, userAgent, browser)
	if err != nil {
		return nil, s.refuseSignIn(ctx, checked, err)
	}
	return u, nil
}

// refuseSignIn returns refusal, no sooner than the floor after the password
// check ended (answerfloor): what follows the check differs by account, and a
// quick or slow refusal would tell which kind it is. Every refusal of a password
// sign-in goes through here, also one decided after the check. What has to be
// written is written before, so the next try meets the new count.
func (s *AuthService) refuseSignIn(ctx context.Context, checked time.Time, refusal error) error {
	s.answers.Hold(ctx, checked)
	return refusal
}

// RecordConsoleSignIn records a completed console sign-in, both factors
// proven: the browser and the network become known. It returns the browser's
// new cookie.
func (s *AuthService) RecordConsoleSignIn(ctx context.Context, userID shared.ID, ipAddress, browser string) string {
	p, err := s.placeOf(ctx, userID, ipAddress, browser)
	if err != nil {
		s.logger.Error("completed console sign-in was not recorded", "error", logger.SanitizeError(err))
		return ""
	}
	return s.signedIn(ctx, userID, p, browser)
}

// RecordConsolePasswordFailure counts a refused console sign-in (a correct
// password the console still turned away) where it came from.
func (s *AuthService) RecordConsolePasswordFailure(ctx context.Context, userID shared.ID, ipAddress, browser string) {
	p, err := s.placeOf(ctx, userID, ipAddress, browser)
	if err != nil {
		s.logger.Error("refused console sign-in was not counted", "error", logger.SanitizeError(err))
		return
	}
	// The password was right: the console shows the failure without a reason.
	s.trySignIn(ctx, userID, p, false, "")
}

// Login authenticates a user and creates a session.
// Returns a global refresh token and list of tenant memberships.
// Client should call ExchangeToken to get a tenant-scoped access token.
func (s *AuthService) Login(ctx context.Context, input LoginInput) (result *LoginResult, err error) {
	defer func() { recordLoginFailure(err) }()

	u, place, checked, err := s.authenticatePassword(ctx, input.Email, input.Password, input.IPAddress, input.UserAgent, input.DeviceToken)
	if err != nil {
		return nil, s.refuseSignIn(ctx, checked, err)
	}

	// A break-glass account signs in on the admin console only. The answer is
	// the wrong-password one, given before any other account state (email
	// verification, second factor) can tell the account apart.
	if refuseBreakGlass(ctx, s.breakGlassGate, s.logger, u, "password") {
		return nil, s.refuseSignIn(ctx, checked, ErrInvalidCredentials)
	}

	// Check if email is verified.
	// If the user is already verified, allow login. Otherwise:
	//
	//   1. SMTP DOWNGRADE PROTECTION: If a verification token was issued at
	//      registration (meaning the platform required verification at that
	//      time), the user MUST verify even if SMTP is now disabled. This
	//      prevents an attacker from triggering SMTP removal to auto-verify
	//      accounts stuck pending verification.
	//
	//   2. Otherwise consult the user's tenant memberships and apply the
	//      strictest per-tenant EmailVerificationMode (always > never > auto).
	//      This makes per-tenant override actually work at login time —
	//      fixes the design flaw where Login passed empty tenantID and the
	//      override was effectively ignored.
	if !u.EmailVerified() {
		if u.EmailVerificationToken() != nil {
			return nil, ErrEmailNotVerified
		}
		if s.shouldRequireEmailVerificationForUser(ctx, u.ID()) {
			return nil, ErrEmailNotVerified
		}
	}

	// A person who signed up with no other way in gets their own
	// organization now, before the second-factor step, so a new owner whose
	// organization asks for a second factor is asked at this sign-in. It
	// never fails the sign-in.
	s.personalOrgs.Ensure(ctx, u, input.IPAddress, input.UserAgent)

	// Second factor. When one is needed, no session exists until it is
	// verified, and nothing is recorded or reset here: only after the second
	// step succeeds, so alternating a correct password with wrong codes still
	// reaches the limit, and a password alone makes no place known.
	challenge, err := s.loginMFAChallenge(ctx, u, input.IPAddress, input.UserAgent)
	if err != nil {
		return nil, err
	}
	if challenge != nil {
		return &LoginResult{User: u, MFAChallenge: challenge}, nil
	}

	u.RecordSuccessfulLogin()
	token := s.signedIn(ctx, u.ID(), place, input.DeviceToken)

	res, err := s.completeLogin(ctx, u, input.IPAddress, input.UserAgent, nil)
	if err != nil {
		return nil, err
	}
	res.DeviceToken = token
	return res, nil
}

// completeLogin opens the session for an authenticated user (password, or
// password plus second factor) and returns the global refresh token and the
// user's memberships. from, when given, is the session of an organization's provider
// that the new one continues with the account's own factor just proven: it ends in the
// same step (session.ErrSessionRevoked when it ended meanwhile).
func (s *AuthService) completeLogin(ctx context.Context, u *userdom.User, ipAddress, userAgent string, from *sessiondom.Session, prepare ...func(*sessiondom.Session)) (*LoginResult, error) {
	// Backstop for the second-factor steps: no session for a break-glass account.
	if refuseBreakGlass(ctx, s.breakGlassGate, s.logger, u, "login_completion") {
		return nil, ErrInvalidCredentials
	}
	// Check session limit
	activeCount, err := s.sessionRepo.CountActiveByUserID(ctx, u.ID())
	if err != nil {
		return nil, fmt.Errorf("failed to count active sessions: %w", err)
	}
	if from != nil {
		activeCount-- // it makes room itself
	}
	if activeCount >= s.config.MaxActiveSessions {
		// Auto-revoke the oldest session to make room for new one
		oldestSession, err := s.sessionRepo.GetOldestActiveByUserID(ctx, u.ID())
		if err != nil {
			return nil, fmt.Errorf("failed to get oldest session: %w", err)
		}
		if oldestSession != nil && (from == nil || oldestSession.ID() != from.ID()) {
			if err := oldestSession.Revoke(); err != nil {
				s.logger.Error("failed to revoke oldest session", "error", err)
			} else if err := s.sessionRepo.Update(ctx, oldestSession); err != nil {
				s.logger.Error("failed to update revoked session", "error", err)
			} else {
				// Also revoke refresh tokens for the old session
				if err := s.refreshTokenRepo.RevokeBySessionID(ctx, oldestSession.ID()); err != nil {
					s.logger.Error("failed to revoke refresh tokens for oldest session", "error", err)
				}
				markSessionRevoked(ctx, s.revocations, s.revocationTTL(), oldestSession.ID().String(), s.logger.Error)
				s.logger.Info("auto-revoked oldest session due to session limit",
					"user_id", u.ID().String(),
					"revoked_session_id", oldestSession.ID().String(),
				)
			}
		}
	}

	// Generate session ID first so we can include it in the JWT
	sessionID := shared.NewID()

	// Query user's tenant memberships in a SINGLE round trip — both
	// active (for token exchange) and suspended (for the "your access
	// is suspended" UI message). The previous code issued two
	// sequential queries to the same table for opposite filters.
	var (
		tenantInfos    []TenantMembershipInfo
		suspendedInfos []TenantMembershipInfo
	)
	memberships, err := s.tenantRepo.GetUserMembershipsWithStatus(ctx, u.ID())
	if err != nil {
		s.logger.Error("failed to get user memberships", "error", err)
		// Continue without memberships — user can still login but won't have tenant access
	} else {
		tenantInfos = make([]TenantMembershipInfo, 0, len(memberships.Active))
		for _, m := range memberships.Active {
			tenantInfos = append(tenantInfos, TenantMembershipInfo{
				TenantID:   m.TenantID,
				TenantSlug: m.TenantSlug,
				TenantName: m.TenantName,
				Role:       m.Role,
			})
		}
		suspendedInfos = make([]TenantMembershipInfo, 0, len(memberships.Suspended))
		for _, m := range memberships.Suspended {
			suspendedInfos = append(suspendedInfos, TenantMembershipInfo{
				TenantID:              m.TenantID,
				TenantSlug:            m.TenantSlug,
				TenantName:            m.TenantName,
				Role:                  m.Role,
				OrganizationSuspended: m.OrganizationSuspended,
				DeletionDueAt:         m.DeletionDueAt,
			})
		}
	}

	// Generate GLOBAL refresh token (no tenant context)
	refreshTokenStr, refreshExpiresAt, err := s.tokenGenerator.GenerateGlobalRefreshToken(
		u.ID().String(),
		u.Email(),
		u.Name(),
		sessionID.String(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate refresh token: %w", err)
	}

	// Create session (we use refresh token hash as access token hash for now,
	// since access tokens will be generated per-tenant via ExchangeToken)
	sess, err := sessiondom.NewWithID(
		sessionID,
		u.ID(),
		refreshTokenStr, // Use refresh token for session tracking
		ipAddress,
		userAgent,
		s.config.SessionDuration,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create session: %w", err)
	}

	if from != nil {
		sess.ContinueFederation(from)
		sess.SetOwnFactorAt(time.Now().UTC())
	}
	for _, f := range prepare {
		f(sess)
	}
	if err := s.sessionRepo.Create(ctx, sess); err != nil {
		return nil, fmt.Errorf("failed to save session: %w", err)
	}
	runSignInHook(ctx, s.onSignIn, u.ID())

	// Store refresh token in database
	refreshToken, err := sessiondom.NewRefreshToken(
		u.ID(),
		sess.ID(),
		refreshTokenStr,
		s.config.RefreshTokenDuration,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create refresh token: %w", err)
	}

	if err := s.refreshTokenRepo.Create(ctx, refreshToken); err != nil {
		return nil, fmt.Errorf("failed to save refresh token: %w", err)
	}

	s.logger.Info("user logged in", "user_id", u.ID().String(), "session_id", sess.ID().String())

	// Audit successful login
	actx := auditapp.AuditContext{
		ActorID:    u.ID().String(),
		ActorEmail: u.Email(),
		ActorIP:    ipAddress,
		UserAgent:  userAgent,
		SessionID:  sess.ID().String(),
	}
	if err := s.auditService.LogUserLogin(ctx, actx, u.ID().String(), u.Email()); err != nil {
		s.logger.Error("failed to log user login", "error", err)
	}

	return &LoginResult{
		User:             u,
		RefreshToken:     refreshTokenStr,
		ExpiresAt:        refreshExpiresAt,
		SessionID:        sess.ID().String(),
		Tenants:          tenantInfos,
		SuspendedTenants: suspendedInfos,
	}, nil
}

// ExchangeTokenInput represents the input for token exchange.
type ExchangeTokenInput struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
	TenantID     string `json:"tenant_id" validate:"required"`
	// UserAgent and ClientBinding identify the client for the rotation grace
	// (as for RefreshToken); either empty means no grace.
	UserAgent     string `json:"-"`
	ClientBinding string `json:"-"`
}

// ExchangeTokenResult represents the result of token exchange.
//
// RefreshToken is the NEW refresh token issued during rotation (S-3-rotate).
// Caller is expected to overwrite the old refresh_token cookie with this value
// — failing to do so means the next ExchangeToken call will fail (the old
// token is now marked used).
type ExchangeTokenResult struct {
	AccessToken  string
	RefreshToken string
	TenantID     string
	TenantSlug   string
	Role         string
	ExpiresAt    time.Time
}

// enforceSSOPolicy is the per-tenant SSO-enforcement gate. Both ExchangeToken
// and RefreshToken call it right after resolving the caller's membership and
// BEFORE minting a tenant-scoped access token — the single choke point through
// which a password session must pass to gain access to a tenant. A session
// issued by THIS tenant's own SAML/OIDC provider and the tenant OWNER always
// pass (break-glass); any other non-owner session — password, social OAuth, or
// another organization's IdP — is refused when the tenant enforces SSO.
func (s *AuthService) enforceSSOPolicy(ctx context.Context, sess *sessiondom.Session, tenantID, role string, mode admitMode) error {
	// Cheap exit: this tenant's own SSO sessions never trip enforcement, so
	// skip the tenant lookup entirely for them.
	if sess.FederatedFor(tenantID) {
		return nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	t, err := s.tenantRepo.GetByID(ctx, tid)
	if err != nil {
		return fmt.Errorf("failed to load tenant for SSO enforcement: %w", err)
	}
	sec, err := t.SecuritySettingsStrict()
	if err != nil {
		// Fail closed: an unreadable security section never admits a session.
		return fmt.Errorf("failed to read SSO enforcement policy: %w", err)
	}
	method := s.authMethodAt(ctx, sess, sess.UserID(), tenantID)
	if !sec.SSOEnforced || method.IsFederated() {
		return nil
	}
	if role == string(tenantdom.RoleOwner) {
		return s.admitBreakGlassOwner(ctx, sess, t, mode)
	}
	if ssoEnforcementDenied(method, role, sec.SSOEnforced) && !s.ssoExceptionAllows(ctx, sess, sec, t.ID().String()) {
		// Log the parsed tenant id (a CodeQL-recognized barrier) + the parsed
		// user id; omit the raw role string to keep no user-derived value in the
		// log entry (CWE-117). The blocked event is fully identified by tenant+user.
		s.logger.Warn("blocked non-SSO session from SSO-enforced tenant",
			"tenant_id", tid.String(), "user_id", sess.UserID().String())
		return ErrSSORequired
	}
	return nil
}

// ErrSSOBreakGlassNeedsMFA: the owner's password is not enough to enter an
// organization that requires SSO; the owner's second factor must have been
// verified at sign-in too.
var ErrSSOBreakGlassNeedsMFA = fmt.Errorf("%w: owner break-glass needs the owner's second factor", ErrSSORequired)

// BreakGlassNotifier tells an organization's administrators about an owner
// break-glass sign-in (TenantService.NotifyAdminsMsg).
type BreakGlassNotifier interface {
	NotifyAdminsMsg(ctx context.Context, tenantID shared.ID, msg *notificationdom.Message, title, body, severity string)
}

// SetBreakGlassNotifier wires the notice sent when an owner uses break-glass.
func (s *AuthService) SetBreakGlassNotifier(n BreakGlassNotifier) { s.breakGlass = n }

// admitBreakGlassOwner admits an owner's non-SSO session to an organization
// that requires SSO, only when the session proved the owner's second factor
// (password AND factor), and records it: an audit entry and a notice to the
// organization's administrators. An owner without a factor is refused: a
// phished password alone must not open an organization whose point is "IdP
// only". Enabling Require SSO needs an owner with a factor and, when that
// factor counts only in some organizations, a password of their own.
func (s *AuthService) admitBreakGlassOwner(ctx context.Context, sess *sessiondom.Session, t *tenantdom.Tenant, mode admitMode) error {
	proven, err := s.ownSecondFactorProven(ctx, sess, sess.UserID(), t.ID().String())
	if err != nil {
		return fmt.Errorf("failed to verify owner second factor: %w", err)
	}
	if !proven {
		s.logger.Warn("refused owner break-glass without a second factor",
			"tenant_id", t.ID().String(), "user_id", sess.UserID().String())
		return ErrSSOBreakGlassNeedsMFA
	}
	// Only a token that is actually minted is a sign-in: a check (the
	// memberships listing, an entry check) answers the same and records nothing.
	if mode == admitMint {
		s.recordBreakGlass(ctx, sess, t)
	}
	return nil
}

func (s *AuthService) recordBreakGlass(ctx context.Context, sess *sessiondom.Session, t *tenantdom.Tenant) {
	ci := clientInfoFrom(ctx)
	if s.auditService != nil {
		ev := auditapp.NewSuccessEvent(auditdom.ActionSSOBreakGlassUsed, auditdom.ResourceTypeUser, sess.UserID().String()).
			WithMessage("Owner signed in with password and second factor to an organization that requires SSO").
			WithSeverity(auditdom.SeverityHigh)
		actx := auditapp.AuditContext{
			TenantID: t.ID().String(), ActorID: sess.UserID().String(),
			ActorIP: ci.IP, UserAgent: ci.UserAgent, SessionID: sess.ID().String(),
		}
		if err := s.auditService.LogEvent(ctx, actx, ev); err != nil {
			s.logger.Warn("audit event was not recorded", "action", "sso.break_glass_used", "error", logger.SanitizeError(err))
		}
	}
	if s.breakGlass != nil {
		s.breakGlass.NotifyAdminsMsg(ctx, t.ID(), notificationdom.Msg("sso.break_glass_used"), "Owner break-glass sign-in",
			"An owner signed in with a password and second factor although this organization requires SSO. If this was not expected, review the audit log and the owners' credentials.",
			"high")
	}
}

// InvitedAccount is a user account prepared for a platform administrator who
// has not chosen a password yet.
type InvitedAccount struct {
	User *userdom.User
	// SetupToken is the raw single-use set-password token; only its hash is
	// stored. The caller delivers it to the new administrator's mailbox.
	SetupToken string
	// ExpiresAt is when the token stops working.
	ExpiresAt time.Time
}

// CreateInvitedAccount creates a verified local account with no password for a
// new platform administrator (RFC-022) and a single-use set-password token
// valid for ttl. Nobody learns a password for the account: the administrator
// chooses one with the emailed link. It refuses an email that already has an
// account (ErrEmailAlreadyExists): with self-registration an attacker can
// pre-register an administrator's email, so linking an existing account would
// hand them the administrator.
func (s *AuthService) CreateInvitedAccount(ctx context.Context, email, name string, ttl time.Duration) (*InvitedAccount, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	if _, err := s.userRepo.GetByEmail(ctx, email); err == nil {
		return nil, ErrEmailAlreadyExists
	} else if !shared.IsNotFound(err) {
		return nil, fmt.Errorf("look up user: %w", err)
	}
	if strings.TrimSpace(name) == "" {
		name = email
	}
	u, err := userdom.NewProvisionedLocalUser(email, name)
	if err != nil {
		return nil, err
	}
	token, err := password.GenerateResetToken()
	if err != nil {
		return nil, fmt.Errorf("generate setup token: %w", err)
	}
	expiresAt := time.Now().Add(ttl)
	// Only the hash is stored; the raw token is emailed.
	u.SetPasswordResetToken(crypto.HashToken(token), expiresAt)
	if err := s.userRepo.Create(ctx, u); err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}
	// Create may not persist the token columns: store it explicitly.
	if err := s.userRepo.Update(ctx, u); err != nil {
		return nil, fmt.Errorf("store setup token: %w", err)
	}
	return &InvitedAccount{User: u, SetupToken: token, ExpiresAt: expiresAt}, nil
}

// AccountActive reports whether the account is active: not suspended,
// deactivated or removed. The admin console checks it on every request. A
// temporary sign-in pause does not count: it limits new password tries, and a
// session that is already open stays open (R19).
func (s *AuthService) AccountActive(ctx context.Context, userID shared.ID) (bool, error) {
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		if shared.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return u.IsActive(), nil
}

// RefreshSessionIdentity is the signed-in user behind a refresh token and how
// that session was authenticated.
type RefreshSessionIdentity struct {
	User       *userdom.User
	AuthMethod sessiondom.AuthMethod
	SessionID  shared.ID
}

// IdentifyRefreshSession validates a refresh token the same way ExchangeToken
// does (signature, stored and unused, family replay detection, active session)
// and returns who is signed in, without issuing or rotating any token. The
// platform admin console uses it to start its own session from the normal
// /login sign-in (RFC-022 rev. 2).
func (s *AuthService) IdentifyRefreshSession(ctx context.Context, refreshToken string) (*RefreshSessionIdentity, error) {
	claims, err := s.tokenGenerator.ValidateRefreshToken(refreshToken)
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}
	storedToken, err := s.refreshTokenRepo.GetByTokenHash(ctx, sessiondom.HashToken(refreshToken))
	if err != nil {
		if errors.Is(err, sessiondom.ErrRefreshTokenNotFound) {
			return nil, sessiondom.ErrRefreshTokenNotFound
		}
		return nil, fmt.Errorf("failed to get refresh token: %w", err)
	}
	if storedToken.IsUsed() {
		s.onRefreshTokenReuse(ctx, storedToken)
		return nil, sessiondom.ErrRefreshTokenRevoked
	}
	if !storedToken.IsValid() {
		return nil, sessiondom.ErrRefreshTokenRevoked
	}
	sess, err := s.sessionRepo.GetByID(ctx, storedToken.SessionID())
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
	return &RefreshSessionIdentity{User: u, AuthMethod: sess.AuthMethod(), SessionID: sess.ID()}, nil
}

// refreshForMintWithGrace checks a refresh token before an access token is
// minted from it (signature, stored and unused with family replay detection,
// active session, active account that may use the main site) and returns the
// stored token, its session and the account; the caller spends the token. It
// applies the rotation grace of RefreshToken: when allowGrace is set, a token already rotated is accepted
// only as the immediately previous token of its session, re-presented by the
// same client (fingerprint) within the client's grace window while its successor is
// still unused; the successor is returned and the caller hands it out again
// instead of rotating. Every other reuse ends the session.
func (s *AuthService) refreshForMintWithGrace(ctx context.Context, refreshToken, flow string, client refreshClient, allowGrace bool) (
	*sessiondom.RefreshToken, *sessiondom.RefreshToken, *sessiondom.Session, *userdom.User, error,
) {
	// Validate the refresh token JWT
	claims, err := s.tokenGenerator.ValidateRefreshToken(refreshToken)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("invalid refresh token: %w", err)
	}

	// Get the refresh token hash and verify it exists in database
	tokenHash := sessiondom.HashToken(refreshToken)
	storedToken, err := s.refreshTokenRepo.GetByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, sessiondom.ErrRefreshTokenNotFound) {
			return nil, nil, nil, nil, sessiondom.ErrRefreshTokenNotFound
		}
		return nil, nil, nil, nil, fmt.Errorf("failed to get refresh token: %w", err)
	}

	// Replay-attack detection: a token that was already used (rotated) being
	// presented again means it was stolen — revoke the entire family so
	// neither the attacker nor the legitimate chain can continue. Mirrors
	// RefreshToken; without it, theft replayed via this endpoint went
	// undetected. With allowGrace, the one exception is the rotation grace
	// (rotationGraceSuccessor): two tabs of one browser, or a tab that missed a
	// rotation by seconds.
	var graceSuccessor *sessiondom.RefreshToken
	if storedToken.IsUsed() {
		if allowGrace {
			graceSuccessor = s.rotationGraceSuccessor(ctx, storedToken, client)
		}
		if graceSuccessor == nil {
			s.onRefreshTokenReuse(ctx, storedToken)
			return nil, nil, nil, nil, sessiondom.ErrRefreshTokenRevoked
		}
	} else if !storedToken.IsValid() {
		return nil, nil, nil, nil, sessiondom.ErrRefreshTokenRevoked
	}

	// Get the session and verify it's still active
	sess, err := s.sessionRepo.GetByID(ctx, storedToken.SessionID())
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to get session: %w", err)
	}
	if !sess.IsActive() {
		return nil, nil, nil, nil, sessiondom.ErrSessionExpired
	}

	// Get user
	userID, err := shared.IDFromString(claims.UserID)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("invalid user id in token: %w", err)
	}

	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to get user: %w", err)
	}

	if refuseBreakGlass(ctx, s.breakGlassGate, s.logger, u, flow) {
		return nil, nil, nil, nil, sessiondom.ErrRefreshTokenRevoked
	}
	// A blocked or suspended account mints nothing, whatever way its session
	// was opened (a federated sign-in does not pass the password checks).
	if !u.IsActive() {
		return nil, nil, nil, nil, ErrAccountSuspended
	}

	return storedToken, graceSuccessor, sess, u, nil
}

// admitMode says whether an admission decision belongs to a token that is
// about to be minted (admitMint: owner break-glass is recorded and announced)
// or only answers "would this session be admitted" (admitCheck: nothing is
// recorded, nobody is notified).
type admitMode int

const (
	admitMint admitMode = iota
	admitCheck
)

// admitSession runs every rule an organization applies before it admits a
// session: the token exchange refuses with the first error, and the account's
// memberships listing reports it (MembershipAdmission), so both always agree.
func (s *AuthService) admitSession(ctx context.Context, sess *sessiondom.Session, u *userdom.User, tenantID, role string, mode admitMode) error {
	// Per-tenant SSO enforcement (break-glass safe): a session not issued by
	// this tenant's own IdP cannot mint a tenant-scoped token for an
	// SSO-enforced tenant unless it is the owner.
	if err := s.enforceSSOPolicy(ctx, sess, tenantID, role, mode); err != nil {
		return err
	}
	// Another organization's identity provider never stands in for the
	// account's own sign-in here (idp_binding.go).
	if err := s.enforceIdPBindingPolicy(ctx, sess, u.ID(), tenantID); err != nil {
		return err
	}
	// Per-tenant 2FA requirement: a session that has not been through the
	// second step cannot mint a token for a tenant that requires 2FA.
	if err := s.enforceMFAPolicy(ctx, sess, u.ID(), tenantID); err != nil {
		return err
	}
	if err := s.enforceEmailVerificationPolicy(ctx, u, tenantID); err != nil {
		return err
	}
	if err := s.enforcePersonalPolicy(ctx, sess, u.ID(), tenantID); err != nil {
		return err
	}
	if err := s.enforceOutsidePrivilegePolicy(ctx, sess, u.ID(), tenantID); err != nil {
		return err
	}
	return s.organizationOpen(ctx, tenantID)
}

// ExchangeToken exchanges a global refresh token for a tenant-scoped access token.
// This is the main method for getting access tokens after login.
func (s *AuthService) ExchangeToken(ctx context.Context, input ExchangeTokenInput) (*ExchangeTokenResult, error) {
	if input.TenantID == "" {
		return nil, ErrTenantRequired
	}

	client := s.exchangeClient(input.UserAgent, input.ClientBinding)
	storedToken, graceSuccessor, sess, u, err := s.refreshForMintWithGrace(ctx, input.RefreshToken, "token_exchange", client, true)
	if err != nil {
		return nil, err
	}

	// Verify user has access to the requested tenant
	memberships, err := s.tenantRepo.GetUserMemberships(ctx, u.ID())
	if err != nil {
		return nil, fmt.Errorf("failed to get user memberships: %w", err)
	}

	var targetMembership *tenantdom.UserMembership
	for _, m := range memberships {
		if m.TenantID == input.TenantID {
			targetMembership = &m
			break
		}
	}

	if targetMembership == nil {
		return nil, ErrTenantAccessDenied
	}

	if err := s.admitSession(ctx, sess, u, input.TenantID, targetMembership.Role, admitMint); err != nil {
		return nil, err
	}

	// Rotate before minting: the presented token is spent first, and a
	// failure to record that refuses the exchange. Marking it after minting
	// (and only logging a failure) could leave the old token usable next to
	// the new one. Every refusal above happens first, so a person held back
	// by a policy keeps a usable session to meet it. A token re-presented
	// within the rotation grace (two tabs switching organizations at once, a
	// tab that missed the rotation) gets the successor already issued, so the
	// session stays one chain.
	newRefreshTokenStr, graceSuccessor, err := s.rotateOrReuseSuccessor(ctx, storedToken, graceSuccessor, u, sess, client)
	if err != nil {
		return nil, err
	}

	// Determine if user is admin (owner or admin role)
	// Owner/Admin: isAdmin=true → bypass permission checks, no permissions in JWT
	// Member/Viewer/Custom: isAdmin=false → permissions fetched from DB on each request
	// This keeps JWT small (< 4KB cookie limit) for all users
	isAdminRole := targetMembership.Role == "owner" || targetMembership.Role == "admin"

	// Generate tenant-scoped access token (with database-driven permissions if available)
	accessToken, err := s.generateTenantScopedAccessToken(
		ctx,
		u.ID().String(),
		u.Email(),
		u.Name(),
		sess.ID().String(),
		jwt.TenantMembership{
			TenantID:   targetMembership.TenantID,
			TenantSlug: targetMembership.TenantSlug,
			Role:       targetMembership.Role,
		},
		isAdminRole,
		// The claim carries the method as seen by this tenant, so the
		// per-request SSO gate decides exactly as token mint did.
		s.authMethodAt(ctx, sess, u.ID(), targetMembership.TenantID).String(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	// Update session activity
	sess.UpdateActivity()
	if err := s.sessionRepo.Update(ctx, sess); err != nil {
		s.logger.Error("failed to update session activity", "error", err)
	}

	if graceSuccessor != nil {
		s.logger.Info("refresh token re-presented within the rotation grace; successor handed out again",
			"session_id", sess.ID().String(), "flow", "token_exchange")
		s.auditRefreshGrace(ctx, sess, u.ID().String(), targetMembership.TenantID, "token_exchange")
	}

	s.logger.Debug("token exchanged",
		"user_id", u.ID().String(),
		"tenant_id", input.TenantID,
		"session_id", sess.ID().String(),
	)

	return &ExchangeTokenResult{
		AccessToken:  accessToken.AccessToken,
		RefreshToken: newRefreshTokenStr,
		TenantID:     accessToken.TenantID,
		TenantSlug:   accessToken.TenantSlug,
		Role:         accessToken.Role,
		ExpiresAt:    accessToken.ExpiresAt,
	}, nil
}

// Logout revokes a session.
func (s *AuthService) Logout(ctx context.Context, sessionID string) error {
	id, err := shared.IDFromString(sessionID)
	if err != nil {
		return fmt.Errorf("invalid session id: %w", err)
	}

	sess, err := s.sessionRepo.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, sessiondom.ErrSessionNotFound) {
			return nil // Already logged out
		}
		return fmt.Errorf("failed to get session: %w", err)
	}

	// Revoke session. One that is over already may still have tokens to end.
	if err := sess.Revoke(); err != nil && !errors.Is(err, sessiondom.ErrSessionRevoked) {
		return fmt.Errorf("failed to revoke session: %w", err)
	}

	if err := s.sessionRepo.Update(ctx, sess); err != nil {
		return fmt.Errorf("failed to update session: %w", err)
	}

	// Revoke all refresh tokens for this session
	if err := s.refreshTokenRepo.RevokeBySessionID(ctx, id); err != nil {
		s.logger.Error("failed to revoke refresh tokens", "error", err)
	}
	markSessionRevoked(ctx, s.revocations, s.revocationTTL(), id.String(), s.logger.Error)

	s.logger.Info("user logged out", "session_id", sessionID)

	// Audit logout (best effort, as we only have session ID here)
	// Ideally we should look up user from session before revoking to get full context
	// For now, simple log
	actx := auditapp.AuditContext{
		ActorID:   sess.UserID().String(),
		SessionID: sessionID,
	}
	// Try to get user email if possible, or just log ID
	if err := s.auditService.LogUserLogout(ctx, actx, sess.UserID().String(), ""); err != nil {
		s.logger.Warn("audit event was not recorded", "action", "auth.logout", "error", logger.SanitizeError(err))
	}

	return nil
}

// LogoutByRefreshToken ends the session a refresh token belongs to. Signing
// out must not depend on the 15-minute access token: a user who idles past
// it and then signs out holds only the refresh token, and the session (with
// its refresh chain) used to stay valid for days after the browser dropped
// its cookies. The token's signature is checked and the stored row names the
// session; a token that is unknown, expired or forged ends nothing and is
// not an error the caller can act on, so it returns nil.
func (s *AuthService) LogoutByRefreshToken(ctx context.Context, refreshToken string) error {
	if _, err := s.tokenGenerator.ValidateRefreshToken(refreshToken); err != nil {
		return nil //nolint:nilerr // nothing to end; the caller clears cookies either way
	}
	stored, err := s.refreshTokenRepo.GetByTokenHash(ctx, sessiondom.HashToken(refreshToken))
	if err != nil {
		if errors.Is(err, sessiondom.ErrRefreshTokenNotFound) {
			return nil
		}
		return fmt.Errorf("failed to get refresh token: %w", err)
	}
	return s.Logout(ctx, stored.SessionID().String())
}

// spendRefreshToken rotates a presented refresh token: one conditional
// update marks it used only if it is still unused and not revoked. When that
// update matches nothing, another request spent (or revoked) the token after
// it was read, so this presentation is a reuse: the session ends exactly as
// for a token presented after rotation. A failure to record the spend refuses
// the request, so the old token can never stay usable next to a new one.
func (s *AuthService) spendRefreshToken(ctx context.Context, stored *sessiondom.RefreshToken) error {
	spent, err := s.refreshTokenRepo.MarkUsedIfUnused(ctx, stored.ID())
	if err != nil {
		return fmt.Errorf("failed to spend refresh token: %w", err)
	}
	if !spent {
		s.onRefreshTokenReuse(ctx, stored)
		return sessiondom.ErrRefreshTokenRevoked
	}
	_ = stored.MarkUsed()
	return nil
}

// ExchangeReuseGraceMax caps the rotation grace of /auth/token
// (ExchangeToken). An exchange is one click (open or switch an organization),
// so a re-presented token only has to cover requests already in flight; the
// window stays far shorter than the one of /auth/refresh, which also covers
// a tab that missed a background rotation.
const ExchangeReuseGraceMax = 5 * time.Second

// refreshClient is the client presenting a refresh token for the rotation
// grace: its fingerprint (refreshClientFingerprint) and how long after a
// rotation the same client may present the replaced token again.
type refreshClient struct {
	fingerprint string
	window      time.Duration
}

// refreshGraceClient builds the grace client of /auth/refresh: the configured
// RefreshReuseGrace.
func (s *AuthService) refreshGraceClient(userAgent, binding string) refreshClient {
	return refreshClient{fingerprint: refreshClientFingerprint(userAgent, binding), window: s.config.RefreshReuseGrace}
}

// exchangeClient builds the grace client of /auth/token: RefreshReuseGrace,
// at most ExchangeReuseGraceMax.
func (s *AuthService) exchangeClient(userAgent, binding string) refreshClient {
	return refreshClient{fingerprint: refreshClientFingerprint(userAgent, binding), window: min(s.config.RefreshReuseGrace, ExchangeReuseGraceMax)}
}

// refreshClientFingerprint is a hash of the client presenting a refresh
// token, recorded on rotation and required to match for the rotation grace.
// It covers the user agent and the client binding: a per-browser random
// secret the web server keeps in its own HttpOnly cookie and forwards in
// X-Refresh-Client-Binding, never sent with the refresh token itself. A copy
// of the refresh token alone (and a user agent, which anyone can guess) is
// therefore not enough to collect the successor inside the grace. Empty when
// either part is missing: the grace then never applies and every re-presented
// token ends the session, as for an API client posting the token in the body.
func refreshClientFingerprint(userAgent, binding string) string {
	if userAgent == "" || binding == "" {
		return ""
	}
	return sessiondom.HashToken("refresh-client:v2:" + binding + "\x00" + userAgent)
}

// rotateRefreshToken spends storedToken and issues its successor in one
// transaction. The successor is derived (jwt.GenerateDerivedRefreshToken) from
// the replaced token's id and its own row times, so a later grace request can
// re-derive the identical token without anything secret being stored. When a
// concurrent request rotated the token first, the loser gets that request's
// successor back if the rotation grace allows it (returned as grace, with an
// empty token), otherwise the session ends as for any reuse.
func (s *AuthService) rotateRefreshToken(
	ctx context.Context, storedToken *sessiondom.RefreshToken, u *userdom.User, sess *sessiondom.Session, client refreshClient,
) (token string, expiresAt time.Time, grace *sessiondom.RefreshToken, err error) {
	issuedAt := time.Now().UTC().Truncate(time.Second)
	expiresAt = issuedAt.Add(s.config.RefreshTokenDuration)
	token, err = s.tokenGenerator.GenerateDerivedRefreshToken(
		u.ID().String(), u.Email(), u.Name(), sess.ID().String(), storedToken.ID().String(), issuedAt, expiresAt)
	if err != nil {
		return "", time.Time{}, nil, fmt.Errorf("failed to generate refresh token: %w", err)
	}
	successor := sessiondom.ReconstituteRefreshToken(shared.NewID(), u.ID(), sess.ID(),
		sessiondom.HashToken(token), storedToken.Family(), expiresAt, nil, nil, issuedAt)

	won, err := s.refreshTokenRepo.RotateIfUnused(ctx, storedToken.ID(), client.fingerprint, successor)
	if err != nil {
		return "", time.Time{}, nil, fmt.Errorf("failed to rotate refresh token: %w", err)
	}
	if won {
		_ = storedToken.MarkUsed()
		return token, expiresAt, nil, nil
	}
	// Lost the race: read the winner's rotation record.
	current, err := s.refreshTokenRepo.GetByID(ctx, storedToken.ID())
	if err == nil {
		if successor := s.rotationGraceSuccessor(ctx, current, client); successor != nil {
			return "", time.Time{}, successor, nil
		}
	}
	s.onRefreshTokenReuse(ctx, storedToken)
	return "", time.Time{}, nil, sessiondom.ErrRefreshTokenUsed
}

// rotationGraceSuccessor returns the successor of a rotated refresh token
// when presenting the rotated token again is still allowed: the grace is on,
// the rotation happened at most the client's grace window ago, the token was not
// revoked since, the same client (fingerprint, compared in constant time)
// rotated it, and its successor is the live head of the same session and
// family (not used, revoked or expired). Only the immediately previous token
// qualifies: once the successor is rotated in turn, the grace is gone. Any
// other case returns nil and the caller treats the request as a reuse.
func (s *AuthService) rotationGraceSuccessor(ctx context.Context, rotated *sessiondom.RefreshToken, client refreshClient) *sessiondom.RefreshToken {
	grace, fingerprint := client.window, client.fingerprint
	if grace <= 0 || rotated == nil || rotated.IsRevoked() || rotated.UsedAt() == nil || rotated.SuccessorID() == nil {
		return nil
	}
	if time.Since(*rotated.UsedAt()) > grace {
		return nil
	}
	recorded := rotated.RotatedFingerprint()
	if fingerprint == "" || recorded == "" || subtle.ConstantTimeCompare([]byte(recorded), []byte(fingerprint)) != 1 {
		return nil
	}
	successor, err := s.refreshTokenRepo.GetByID(ctx, *rotated.SuccessorID())
	if err != nil {
		return nil
	}
	if successor.SessionID() != rotated.SessionID() || successor.Family() != rotated.Family() ||
		successor.UserID() != rotated.UserID() || !successor.IsValid() {
		return nil
	}
	return successor
}

// rederiveSuccessor rebuilds the successor token string from its row and
// returns it only when it hashes to the stored value (constant time). A
// mismatch (the user's name or email changed in between) refuses the grace.
func (s *AuthService) rederiveSuccessor(rotated, successor *sessiondom.RefreshToken, u *userdom.User, sess *sessiondom.Session) (string, bool) {
	token, err := s.tokenGenerator.GenerateDerivedRefreshToken(
		u.ID().String(), u.Email(), u.Name(), sess.ID().String(), rotated.ID().String(),
		successor.CreatedAt(), successor.ExpiresAt())
	if err != nil || !successor.VerifyToken(token) {
		return "", false
	}
	return token, true
}

// rotateOrReuseSuccessor rotates storedToken (rotateRefreshToken), or, when
// the token was already rotated and the grace allows it (graceSuccessor set
// by the caller, or found when this request lost the rotation race), hands
// out the successor already issued: the same token string, re-derived from
// its row and checked against its stored hash. A successor that does not
// re-derive ends the session as any reuse does. It returns the token string
// and the successor it re-used (nil after a normal rotation).
func (s *AuthService) rotateOrReuseSuccessor(
	ctx context.Context, storedToken, graceSuccessor *sessiondom.RefreshToken, u *userdom.User, sess *sessiondom.Session, client refreshClient,
) (string, *sessiondom.RefreshToken, error) {
	if graceSuccessor == nil {
		token, _, lost, err := s.rotateRefreshToken(ctx, storedToken, u, sess, client)
		if err != nil {
			return "", nil, err
		}
		if lost == nil {
			return token, nil, nil
		}
		graceSuccessor = lost
	}
	token, ok := s.rederiveSuccessor(storedToken, graceSuccessor, u, sess)
	if !ok {
		s.onRefreshTokenReuse(ctx, storedToken)
		return "", nil, sessiondom.ErrRefreshTokenUsed
	}
	return token, graceSuccessor, nil
}

// onRefreshTokenReuse handles a refresh token presented after it was already
// rotated. Either the legitimate client or a thief holds a copy, and there is
// no telling which, so the whole session ends: its token family, its other
// refresh tokens and (through the revocation store) its access tokens, which
// used to stay valid until they expired. The event is audited for alerting.
func (s *AuthService) onRefreshTokenReuse(ctx context.Context, stored *sessiondom.RefreshToken) {
	s.logger.Warn("SECURITY: refresh token reused; ending the session",
		"family", stored.Family().String(), "session_id", stored.SessionID().String())
	if err := s.refreshTokenRepo.RevokeByFamily(ctx, stored.Family()); err != nil {
		s.logger.Error("failed to revoke token family", "error", err)
	}
	if sess, err := s.sessionRepo.GetByID(ctx, stored.SessionID()); err == nil && sess.IsActive() {
		if err := sess.Revoke(); err == nil {
			if err := s.sessionRepo.Update(ctx, sess); err != nil {
				s.logger.Error("failed to revoke session after refresh token reuse", "error", err)
			}
		}
	}
	if err := s.refreshTokenRepo.RevokeBySessionID(ctx, stored.SessionID()); err != nil {
		s.logger.Error("failed to revoke session refresh tokens", "error", err)
	}
	markSessionRevoked(ctx, s.revocations, s.revocationTTL(), stored.SessionID().String(), s.logger.Error)
	s.audit(ctx, auditapp.AuditContext{ActorID: stored.UserID().String(), SessionID: stored.SessionID().String()},
		auditapp.NewSuccessEvent(auditdom.ActionAuthSessionRevoked, auditdom.ResourceTypeUser, stored.UserID().String()).
			WithSeverity(auditdom.SeverityHigh).
			WithMessage("Refresh token reused after rotation: session ended (possible token theft)").
			WithMetadata("reason", "refresh_token_reuse"))
}

// auditRefreshGrace records that a rotated refresh token was accepted again
// inside the rotation grace and its successor handed out a second time. Low
// severity: it is the normal case of two tabs of one browser, but an
// investigator needs to see a successor leave twice.
func (s *AuthService) auditRefreshGrace(ctx context.Context, sess *sessiondom.Session, userID, tenantID, flow string) {
	ci := clientInfoFrom(ctx)
	s.audit(ctx, auditapp.AuditContext{
		TenantID: tenantID, ActorID: userID, ActorIP: ci.IP, UserAgent: ci.UserAgent, SessionID: sess.ID().String(),
	}, auditapp.NewSuccessEvent(auditdom.ActionAuthRefreshGrace, auditdom.ResourceTypeUser, userID).
		WithSeverity(auditdom.SeverityLow).
		WithMessage("Rotated refresh token accepted again within the rotation grace; successor handed out a second time").
		WithMetadata("session_id", sess.ID().String()).
		WithMetadata("flow", flow))
}

// RefreshTokenInput represents the input for token refresh.
// Requires tenant_id to generate tenant-scoped access token.
type RefreshTokenInput struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
	TenantID     string `json:"tenant_id" validate:"required"`
	IPAddress    string `json:"-"`
	UserAgent    string `json:"-"`
	// ClientBinding is the browser's binding secret (X-Refresh-Client-Binding,
	// see refreshClientFingerprint); empty means no grace.
	ClientBinding string `json:"-"`
}

// RefreshTokenResult represents the result of token refresh.
// Returns a new global refresh token and tenant-scoped access token.
type RefreshTokenResult struct {
	AccessToken      string    // Tenant-scoped access token
	RefreshToken     string    // New global refresh token (rotated)
	TenantID         string    // Tenant ID the access token is scoped to
	TenantSlug       string    // Tenant slug
	Role             string    // User's role in this tenant
	ExpiresAt        time.Time // Access token expiration
	RefreshExpiresAt time.Time // Refresh token expiration (for cookie)
}

// RefreshToken rotates the refresh token and issues new tenant-scoped access token.
// This implements token rotation for security while providing tenant-scoped access.
func (s *AuthService) RefreshToken(ctx context.Context, input RefreshTokenInput) (*RefreshTokenResult, error) {
	if input.TenantID == "" {
		return nil, ErrTenantRequired
	}

	// Validate the refresh token JWT
	claims, err := s.tokenGenerator.ValidateRefreshToken(input.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}

	// Get the refresh token hash
	tokenHash := sessiondom.HashToken(input.RefreshToken)

	// Find the refresh token in database
	storedToken, err := s.refreshTokenRepo.GetByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, sessiondom.ErrRefreshTokenNotFound) {
			return nil, sessiondom.ErrRefreshTokenNotFound
		}
		return nil, fmt.Errorf("failed to get refresh token: %w", err)
	}

	// A token presented again after its rotation is a reuse, except within
	// the rotation grace: the same client re-presenting the token it just
	// rotated (requests already in flight when the rotation answered) gets
	// the successor that rotation issued. Anything else ends the session.
	client := s.refreshGraceClient(input.UserAgent, input.ClientBinding)
	var graceSuccessor *sessiondom.RefreshToken
	if storedToken.IsUsed() {
		graceSuccessor = s.rotationGraceSuccessor(ctx, storedToken, client)
		if graceSuccessor == nil {
			s.onRefreshTokenReuse(ctx, storedToken)
			return nil, sessiondom.ErrRefreshTokenUsed
		}
	} else if !storedToken.IsValid() {
		return nil, sessiondom.ErrRefreshTokenRevoked
	}

	// Get the session
	sess, err := s.sessionRepo.GetByID(ctx, storedToken.SessionID())
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	if !sess.IsActive() {
		return nil, sessiondom.ErrSessionExpired
	}

	// Get user
	userID, err := shared.IDFromString(claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("invalid user id in token: %w", err)
	}

	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	// A break-glass account holds no main-site session.
	if refuseBreakGlass(ctx, s.breakGlassGate, s.logger, u, "refresh_token") {
		return nil, sessiondom.ErrRefreshTokenRevoked
	}
	if !u.IsActive() {
		return nil, ErrAccountSuspended
	}

	// Verify user has access to the requested tenant
	memberships, err := s.tenantRepo.GetUserMemberships(ctx, u.ID())
	if err != nil {
		return nil, fmt.Errorf("failed to get user memberships: %w", err)
	}

	var targetMembership *tenantdom.UserMembership
	for _, m := range memberships {
		if m.TenantID == input.TenantID {
			targetMembership = &m
			break
		}
	}

	if targetMembership == nil {
		return nil, ErrTenantAccessDenied
	}

	// A suspended organization is refused before the refresh token is
	// spent: the session stays usable for the member's other
	// organizations. Only after the membership check, so a session cannot
	// learn whether an organization it does not belong to is suspended.
	if err := s.organizationOpen(ctx, input.TenantID); err != nil {
		return nil, err
	}

	// Per-tenant SSO enforcement (break-glass safe): re-checked on every refresh
	// so toggling sso_enforced on takes effect the next time a non-SSO session
	// refreshes its tenant-scoped token. Sessions issued by this tenant's own
	// IdP and the owner pass.
	if err := s.enforceSSOPolicy(ctx, sess, input.TenantID, targetMembership.Role, admitMint); err != nil {
		return nil, err
	}
	// Another organization's identity provider never stands in for the
	// account's own sign-in here (idp_binding.go).
	if err := s.enforceIdPBindingPolicy(ctx, sess, u.ID(), input.TenantID); err != nil {
		return nil, err
	}
	// Per-tenant 2FA requirement: a password session whose user has not
	// enrolled cannot mint a token for a tenant that requires 2FA.
	if err := s.enforceMFAPolicy(ctx, sess, u.ID(), input.TenantID); err != nil {
		return nil, err
	}
	if err := s.enforceEmailVerificationPolicy(ctx, u, input.TenantID); err != nil {
		return nil, err
	}
	if err := s.enforcePersonalPolicy(ctx, sess, u.ID(), input.TenantID); err != nil {
		return nil, err
	}
	if err := s.enforceOutsidePrivilegePolicy(ctx, sess, u.ID(), input.TenantID); err != nil {
		return nil, err
	}

	// Rotate the token. Every refusal above happens first, so a person held
	// back by a policy (for example 2FA they still have to set up) keeps a
	// usable session to meet it.
	var newRefreshTokenStr string
	var refreshExpiresAt time.Time
	if graceSuccessor == nil {
		newRefreshTokenStr, refreshExpiresAt, graceSuccessor, err = s.rotateRefreshToken(ctx, storedToken, u, sess, client)
		if err != nil {
			return nil, err
		}
	}
	if graceSuccessor != nil {
		// Hand out the successor already issued: the same token string,
		// re-derived from its row and checked against its stored hash, so the
		// family stays one chain.
		tok, ok := s.rederiveSuccessor(storedToken, graceSuccessor, u, sess)
		if !ok {
			s.onRefreshTokenReuse(ctx, storedToken)
			return nil, sessiondom.ErrRefreshTokenUsed
		}
		newRefreshTokenStr, refreshExpiresAt = tok, graceSuccessor.ExpiresAt()
		s.logger.Info("refresh token re-presented within the rotation grace; successor handed out again",
			"session_id", sess.ID().String(), "flow", "refresh")
		s.auditRefreshGrace(ctx, sess, u.ID().String(), targetMembership.TenantID, "refresh")
	}

	// Determine if user is admin (owner or admin role)
	// Owner/Admin: isAdmin=true → bypass permission checks, no permissions in JWT
	// Member/Viewer/Custom: isAdmin=false → permissions fetched from DB on each request
	isRefreshAdminRole := targetMembership.Role == "owner" || targetMembership.Role == "admin"

	// Generate TENANT-SCOPED access token (with database-driven permissions if available)
	accessToken, err := s.generateTenantScopedAccessToken(
		ctx,
		u.ID().String(),
		u.Email(),
		u.Name(),
		sess.ID().String(),
		jwt.TenantMembership{
			TenantID:   targetMembership.TenantID,
			TenantSlug: targetMembership.TenantSlug,
			Role:       targetMembership.Role,
		},
		isRefreshAdminRole,
		s.authMethodAt(ctx, sess, u.ID(), targetMembership.TenantID).String(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	// Update session activity
	sess.UpdateActivity()
	if err := s.sessionRepo.Update(ctx, sess); err != nil {
		s.logger.Error("failed to update session activity", "error", err)
	}

	s.logger.Debug("token refreshed",
		"user_id", u.ID().String(),
		"tenant_id", input.TenantID,
		"session_id", sess.ID().String(),
	)

	return &RefreshTokenResult{
		AccessToken:      accessToken.AccessToken,
		RefreshToken:     newRefreshTokenStr,
		TenantID:         accessToken.TenantID,
		TenantSlug:       accessToken.TenantSlug,
		Role:             accessToken.Role,
		ExpiresAt:        accessToken.ExpiresAt,
		RefreshExpiresAt: refreshExpiresAt,
	}, nil
}

// VerifyEmail verifies a user's email with the verification token.
func (s *AuthService) VerifyEmail(ctx context.Context, token string) error {
	// Tokens are stored hashed at rest; look up by hash of the raw token.
	u, err := s.lookupByTokenWithPaddedFallback(token, func(h string) (*userdom.User, error) {
		return s.userRepo.GetByEmailVerificationToken(ctx, h)
	})
	if err != nil {
		// The repository reports an unknown/expired token as
		// userdom.ErrInvalidVerificationToken (not ErrNotFound); both are a 400.
		if shared.IsNotFound(err) || errors.Is(err, userdom.ErrInvalidVerificationToken) {
			return ErrInvalidVerificationToken
		}
		return fmt.Errorf("failed to get user: %w", err)
	}

	// Check if token is expired
	if u.EmailVerificationExpiresAt() != nil && time.Now().After(*u.EmailVerificationExpiresAt()) {
		return ErrInvalidVerificationToken
	}

	// Security: Clear verification token FIRST to prevent race condition reuse (CWE-640).
	u.VerifyEmail()

	if err := s.userRepo.Update(ctx, u); err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}

	s.logger.Info("email verified", "user_id", u.ID().String())
	return nil
}

// ForgotPasswordInput represents the input for password reset request.
type ForgotPasswordInput struct {
	Email string `json:"email" validate:"required,email"`
	// ByAdministrator: a platform administrator sends the link, so a refusal
	// is not a try of the person.
	ByAdministrator bool `json:"-"`
}

// ForgotPasswordResult represents the result of password reset request.
type ForgotPasswordResult struct {
	Token string // Reset token (should be sent via email in production)
}

// passwordResetResendWait is how long after a reset link was e-mailed no new
// one is made at the person's own request.
const passwordResetResendWait = 15 * time.Minute

// ForgotPassword initiates a password reset.
func (s *AuthService) ForgotPassword(ctx context.Context, input ForgotPasswordInput) (*ForgotPasswordResult, error) {
	email := strings.TrimSpace(strings.ToLower(input.Email))
	// noLink notes why no link was made, for a person who asked: an
	// administrator is told on the spot.
	noLink := func(reason refusedsignin.Reason) {
		if !input.ByAdministrator {
			recordRefused(ctx, s.refused, email, reason)
		}
	}

	u, err := s.userRepo.GetByEmail(ctx, email)
	if err != nil {
		if shared.IsNotFound(err) {
			// Don't reveal if email exists
			noLink(refusedsignin.ResetNoAccount)
			return &ForgotPasswordResult{}, nil
		}
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	// Only allow password reset for local users
	if u.AuthProvider() != userdom.AuthProviderLocal {
		noLink(refusedsignin.ResetOtherSignIn)
		return &ForgotPasswordResult{}, nil
	}
	// A mailbox on a domain whose verified owner lost it (lapsed or
	// re-registered) proves nothing (RFC-058): no reset link by email. The
	// person recovers through an administrator-issued setup link. The answer
	// is the same as for an unknown address.
	if s.lapsedDomains != nil {
		if at := strings.LastIndex(email, "@"); at >= 0 {
			lapsed, lerr := s.lapsedDomains.IsLapsedSSODomain(ctx, email[at+1:])
			if lerr != nil || lapsed {
				s.logger.Warn("password reset by email refused: the email domain lost its verified owner",
					"user_id", u.ID().String(), "lookup_failed", lerr != nil)
				if lapsed {
					noLink(refusedsignin.ResetDomainLapsed)
				}
				return &ForgotPasswordResult{}, nil //nolint:nilerr // fail closed, same answer as an unknown address
			}
		}
	}

	// An account whose sign-in an organization's SSO manages gets no
	// password by email: the IdP is its way in (managed_sign_in.go). No token
	// is stored and nothing is sent; the answer is the one an unknown
	// address gets. An unknown answer refuses too (fail closed).
	if managed, merr := s.passwordManagedBySSO(ctx, u); merr != nil || managed {
		s.logger.Warn("password reset by email refused: the account signs in through its organization's single sign-on",
			"user_id", u.ID().String(), "lookup_failed", merr != nil)
		if managed {
			noLink(refusedsignin.ResetOtherSignIn)
		}
		return &ForgotPasswordResult{}, nil //nolint:nilerr // fail closed, same answer as an unknown address
	}

	// Generate reset token
	token, err := password.GenerateResetToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate reset token: %w", err)
	}

	// Store only the hash at rest; the raw token is emailed to the user. A
	// person who asks again while the last mail is recent gets no new one, so
	// asking cannot end a link already sent or fill the mailbox (R20). An
	// administrator's send is not held back.
	now := time.Now()
	var unlessSentAfter time.Time
	if !input.ByAdministrator {
		unlessSentAfter = now.Add(-passwordResetResendWait)
	}
	stored, err := s.userRepo.ClaimMailResetLink(ctx, u.ID(), crypto.HashToken(token), now.Add(s.config.PasswordResetDuration), unlessSentAfter)
	if err != nil {
		return nil, fmt.Errorf("failed to store reset token: %w", err)
	}
	if !stored {
		return &ForgotPasswordResult{}, nil
	}

	s.logger.Info("password reset requested", "user_id", u.ID().String())

	return &ForgotPasswordResult{Token: token}, nil
}

// ReleaseResetLink withdraws a link ForgotPassword returned whose mail could
// not be sent, so the person can ask again at once.
func (s *AuthService) ReleaseResetLink(ctx context.Context, token string) error {
	return s.userRepo.ReleaseMailResetLink(ctx, crypto.HashToken(token))
}

// ResetPasswordInput represents the input for password reset.
type ResetPasswordInput struct {
	// RevokeAPIKeys also revokes every API key the person owns, in every
	// organization. Connected applications (MCP grants) are always revoked.
	RevokeAPIKeys bool   `json:"-"`
	Token         string `json:"token" validate:"required"`
	NewPassword   string `json:"new_password" validate:"required,min=8,max=128"`
	// Email is the address the link named; empty for a link without one. When
	// set it must be the token's account.
	Email     string `json:"-"`
	IPAddress string `json:"-"`
	UserAgent string `json:"-"`
	// DeviceToken is the browser's known-browser cookie; NewDeviceToken,
	// when set, receives the one that makes this browser known after the
	// reset.
	DeviceToken    string  `json:"-"`
	NewDeviceToken *string `json:"-"`
}

// ResetPassword resets a user's password using the reset token.
func (s *AuthService) ResetPassword(ctx context.Context, input ResetPasswordInput) error {
	// Tokens are stored hashed at rest; look up by hash of the raw token.
	storedHash := ""
	u, err := s.lookupByTokenWithPaddedFallback(input.Token, func(h string) (*userdom.User, error) {
		storedHash = h
		return s.userRepo.GetByPasswordResetToken(ctx, h)
	})
	if err != nil {
		// The repository reports an unknown, used or expired token as
		// userdom.ErrInvalidPasswordResetToken (not ErrNotFound). Both must be a
		// 400 "invalid or expired" — this is what a used or expired set-password
		// link hits, and it used to surface as a 500.
		if shared.IsNotFound(err) || errors.Is(err, userdom.ErrInvalidPasswordResetToken) {
			return ErrInvalidResetToken
		}
		return fmt.Errorf("failed to get user: %w", err)
	}

	// Check if token is expired. The lookup holds a mailed link to its own
	// expiry; this is for the handed-over one.
	if t := u.PasswordResetToken(); t != nil && *t == storedHash &&
		u.PasswordResetExpiresAt() != nil && time.Now().After(*u.PasswordResetExpiresAt()) {
		return ErrInvalidResetToken
	}

	// The form shows, and the password manager stores, the address the link
	// named. A pair that does not match (a forged link, or an address changed
	// since) gets the invalid-link answer and spends nothing.
	if email := strings.TrimSpace(input.Email); email != "" && !strings.EqualFold(email, u.Email()) {
		s.logger.Warn("password link refused: it names another address than its account", "user_id", u.ID().String())
		return ErrInvalidResetToken
	}

	// A link that reached an SSO-managed account (one issued before its
	// first SSO sign-in, or by any path that did not check) sets no
	// password: the same answer as a used or expired link.
	if managed, merr := s.passwordManagedBySSO(ctx, u); merr != nil || managed {
		s.logger.Warn("password link refused: the account signs in through its organization's single sign-on",
			"user_id", u.ID().String(), "lookup_failed", merr != nil)
		return ErrInvalidResetToken
	}

	// Validate new password
	if err := s.passwordHasher.Validate(input.NewPassword); err != nil {
		return fmt.Errorf("password validation failed: %w", err)
	}

	// A first password (an administrator's setup link) is a set, not a
	// change: no "your password was changed" notice for it.
	firstPassword := u.PasswordHash() == nil
	// A first password on an account that was already signing in adds a way
	// in, so the account is told.
	accountInUse := u.LastLoginAt() != nil

	// Security: Clear reset token FIRST to prevent race condition reuse (CWE-640).
	// If two concurrent requests use the same token, the first clears it and
	// the second will fail at GetByPasswordResetToken (token no longer exists).
	// The clear is one conditional UPDATE on the stored hash: of two
	// concurrent submits of the same link exactly one proceeds.
	consumed, err := s.userRepo.ConsumePasswordResetToken(ctx, u.ID(), storedHash)
	if err != nil {
		return fmt.Errorf("failed to clear reset token: %w", err)
	}
	if !consumed {
		return ErrInvalidResetToken
	}
	u.ClearPasswordResetToken()
	// The link reached this mailbox, which proves the address: an account
	// still waiting for its verification email is verified by it.
	u.VerifyEmail()
	if err := s.userRepo.Update(ctx, u); err != nil {
		return fmt.Errorf("failed to clear reset token: %w", err)
	}

	// Hash new password
	passwordHash, err := s.passwordHasher.Hash(input.NewPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	// Update password
	if err := u.SetPasswordHash(passwordHash); err != nil {
		return fmt.Errorf("failed to set password hash: %w", err)
	}

	if err := s.userRepo.UpdatePasswordHash(ctx, u.ID(), passwordHash); err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}

	// Revoke all sessions (and their refresh tokens), after the old password
	// stopped working: a sign-in with it in between would keep its session.
	s.revokeUserSessions(ctx, u.ID(), shared.ID{})
	s.sessionsRevoked.RevokeAPIKeysIf(ctx, input.RevokeAPIKeys, u.ID())

	via, message := "reset", "Password reset by emailed link; all sessions signed out"
	if firstPassword {
		via, message = "setup", "Password set by setup link"
	}
	s.audit(ctx, auditapp.AuditContext{
		ActorID: u.ID().String(), ActorEmail: u.Email(), ActorIP: input.IPAddress, UserAgent: input.UserAgent,
	}, auditapp.NewSuccessEvent(auditdom.ActionAuthPasswordChanged, auditdom.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage(message).
		WithMetadata("via", via))
	if (!firstPassword || accountInUse) && s.securityNotifier != nil {
		s.securityNotifier.NotifyPasswordChanged(ctx, u.Email(), u.Name(), input.IPAddress)
	}
	if firstPassword && accountInUse {
		s.tellFirstPassword(ctx, u)
	}

	if input.NewDeviceToken != nil {
		*input.NewDeviceToken = s.browserTokenAfterChange(ctx, u.ID(), input.DeviceToken)
	}

	s.logger.Info("password reset completed", "user_id", u.ID().String())
	return nil
}

// tellFirstPassword puts the notice of a first password in the app, in each
// of the account's organizations, for the account alone.
func (s *AuthService) tellFirstPassword(ctx context.Context, u *userdom.User) {
	if s.ownerNotices == nil || s.tenantRepo == nil {
		return
	}
	memberships, err := s.tenantRepo.GetUserMemberships(ctx, u.ID())
	if err != nil {
		s.logger.Error("list organizations for a first password notice", "user_id", u.ID().String(), "error", logger.SanitizeError(err))
		return
	}
	uid := u.ID()
	for _, m := range memberships {
		tenantID, err := shared.IDFromString(m.TenantID)
		if err != nil {
			continue
		}
		if err := s.ownerNotices.Notify(ctx, notificationdom.NotificationParams{
			TenantID:         tenantID,
			Audience:         notificationdom.AudienceUser,
			AudienceID:       &uid,
			NotificationType: notificationdom.TypeSystemAlert,
			Title:            "Your account now has a password",
			Body:             "If this was not you, contact your administrator at once.",
			Message:          notificationdom.Msg("account.first_password"),
			Severity:         notificationdom.SeverityMedium,
			ResourceType:     "user",
		}); err != nil {
			s.logger.Error("notify of a first password", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
}

// Why a sign-in was refused, beside userdom.FailedLoginWrongPassword. For the
// service log only: no answer and no metric carries it.
const (
	refusedAccountLocked  = "account_locked"
	refusedUnknownAccount = "unknown_account"
	refusedNoPassword     = "no_password"
)

// logRefusedSignIn says in the service log why a sign-in was refused, with the
// account's id when there is one. The address is personal data, and for an
// unknown account it may be a password typed into the wrong field: it is left
// out, and the audit entry has it for an existing account.
func (s *AuthService) logRefusedSignIn(reason string, u *userdom.User) {
	if u == nil {
		s.logger.Info("sign-in refused", "reason", reason)
		return
	}
	s.logger.Info("sign-in refused", "reason", reason, "user_id", u.ID().String())
}

// ownPasswordCheck checks a signed-in person's password within the limit of
// their own checks (step-up, 2FA and password changes).
func (s *AuthService) ownPasswordCheck(ctx context.Context, u *userdom.User, pw string) (bool, error) {
	hash := u.PasswordHash()
	if hash == nil {
		return false, ErrPasswordMismatch
	}
	return s.ownCheck(ctx, u.ID(), userdom.FailedLoginWrongPassword, func() (bool, error) {
		return s.passwordHasher.Verify(pw, *hash) == nil, nil
	})
}

// ownCheck refuses while the person's own checks are paused, runs check, and
// counts its outcome, in the count of its kind, before trusting it.
func (s *AuthService) ownCheck(ctx context.Context, id shared.ID, kind string, check func() (bool, error)) (bool, error) {
	if err := s.ownLocked(ctx, id); err != nil {
		return false, err
	}
	ok, err := check()
	if err != nil {
		return false, err
	}
	if err := s.ownTry(ctx, id, ok, kind); err != nil {
		return false, err
	}
	return ok, nil
}

// ChangePasswordInput represents the input for changing password.
type ChangePasswordInput struct {
	CurrentPassword string `json:"current_password" validate:"required"`
	NewPassword     string `json:"new_password" validate:"required,min=8,max=128"`
	// CurrentSessionID, when set, is the session making the change: it stays
	// signed in while every other session is revoked. Empty revokes all.
	CurrentSessionID string `json:"-"`
	// RevokeAPIKeys also revokes every API key the person owns.
	RevokeAPIKeys bool   `json:"-"`
	IPAddress     string `json:"-"`
	UserAgent     string `json:"-"`
}

// ChangePassword changes a user's password (requires authentication).
func (s *AuthService) ChangePassword(ctx context.Context, userID string, input ChangePasswordInput) error {
	id, err := shared.IDFromString(userID)
	if err != nil {
		return fmt.Errorf("invalid user id: %w", err)
	}

	u, err := s.userRepo.GetByID(ctx, id)
	if err != nil {
		return fmt.Errorf("failed to get user: %w", err)
	}

	// Only allow password change for local users
	if u.AuthProvider() != userdom.AuthProviderLocal {
		return errors.New("password change not supported for this auth provider")
	}

	// Verify current password. A wrong one counts toward the limit of the
	// person's own checks, and a paused count takes no guesses, so a stolen
	// session cannot guess the password here without limit
	// (settings audit A-M2; the route is also rate limited).
	passwordHash := u.PasswordHash()
	if passwordHash == nil {
		return errors.New("no password set for this user")
	}
	ok, err := s.ownPasswordCheck(ctx, u, input.CurrentPassword)
	if err != nil {
		return err
	}
	if !ok {
		return ErrPasswordMismatch
	}
	if err := s.accountActsAllowed(ctx, u.ID(), input.CurrentSessionID); err != nil {
		return err
	}

	// Validate new password
	if err := s.passwordHasher.Validate(input.NewPassword); err != nil {
		return fmt.Errorf("password validation failed: %w", err)
	}

	// Hash new password
	newPasswordHash, err := s.passwordHasher.Hash(input.NewPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	// Update password
	if err := u.SetPasswordHash(newPasswordHash); err != nil {
		return fmt.Errorf("failed to set password: %w", err)
	}

	if err := s.userRepo.UpdatePasswordHash(ctx, u.ID(), newPasswordHash); err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}

	// Security: revoke every other session and its refresh tokens so a
	// password change invalidates any other/stolen session (AUTHZ-10). The
	// session making the change stays signed in; with no current session id
	// everything is revoked, like ResetPassword.
	except, _ := shared.IDFromString(input.CurrentSessionID)
	s.revokeUserSessions(ctx, u.ID(), except)
	s.sessionsRevoked.RevokeAPIKeysIf(ctx, input.RevokeAPIKeys, u.ID())

	s.audit(ctx, auditapp.AuditContext{
		ActorID: u.ID().String(), ActorEmail: u.Email(), ActorIP: input.IPAddress,
		UserAgent: input.UserAgent, SessionID: input.CurrentSessionID,
	}, auditapp.NewSuccessEvent(auditdom.ActionAuthPasswordChanged, auditdom.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage("Password changed; other sessions signed out"))
	if s.securityNotifier != nil {
		s.securityNotifier.NotifyPasswordChanged(ctx, u.Email(), u.Name(), input.IPAddress)
	}

	s.logger.Info("password changed", "user_id", u.ID().String())
	return nil
}

// ValidateAccessToken validates an access token and returns the claims.
func (s *AuthService) ValidateAccessToken(tokenString string) (*jwt.Claims, error) {
	return s.tokenGenerator.ValidateAccessToken(tokenString)
}

// CreateFirstTeamInput represents the input for creating first team.
type CreateFirstTeamInput struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
	TeamName     string `json:"team_name" validate:"required,min=2,max=100"`
	TeamSlug     string `json:"team_slug" validate:"required,min=3,max=50"`
	// ModulePresetID is the starting set picked on the form (a preset of
	// pkg/domain/module); empty keeps every module on. The handler refuses an
	// unknown id before anything is created.
	ModulePresetID string `json:"module_preset_id,omitempty"`
	// IPAddress and UserAgent are recorded in the tenant.created audit event.
	IPAddress string `json:"-"`
	UserAgent string `json:"-"`
}

// CreateFirstTeamResult represents the result of creating first team.
type CreateFirstTeamResult struct {
	AccessToken  string               `json:"access_token"`
	RefreshToken string               `json:"refresh_token"` // Rotated refresh token
	ExpiresAt    time.Time            `json:"expires_at"`
	Tenant       TenantMembershipInfo `json:"tenant"`
	// MFARequired: the organization exists but requires two-factor
	// authentication from its owner, which this session has not proved. No
	// access token is minted; the rotated refresh token keeps the person
	// signed in so the second factor is set up in place
	// (POST /auth/mfa/enroll/session, which still asks for a recent sign-in).
	MFARequired bool `json:"mfa_required,omitempty"`
}

// ModulePresetApplier applies a module preset to an organization (wired to
// module.ModuleService.ApplyPreset).
type ModulePresetApplier func(ctx context.Context, tenantID, presetID string, actx auditapp.AuditContext) error

// SetModulePresetApplier wires the starting set applied at organization
// creation.
func (s *AuthService) SetModulePresetApplier(a ModulePresetApplier) { s.presets = a }

// SelfServiceLimits is the slice of the entitlement service the
// self-service creation paths use: the limits a new organization starts
// with, and the per-person organization cap.
type SelfServiceLimits interface {
	SelfServiceDefaults(ctx context.Context) (limits.Limits, int, error)
	CheckOrgsPerUser(ctx context.Context, userID shared.ID) error
}

// SetSelfServiceLimits wires the self-service default limits.
func (s *AuthService) SetSelfServiceLimits(l SelfServiceLimits) { s.selfServiceLimits = l }

// SetOrganizationGate wires the organization access gate: no tenant-scoped
// token is minted or refreshed for a suspended organization.
func (s *AuthService) SetOrganizationGate(g tenantdom.AccessGate) { s.orgGate = g }

// organizationOpen refuses a suspended organization (and one whose status
// cannot be read: the gate fails closed). It runs with the other per-tenant
// sign-in policies, before the refresh token is spent.
func (s *AuthService) organizationOpen(ctx context.Context, tenantID string) error {
	if s.orgGate == nil {
		return nil
	}
	id, err := shared.IDFromString(tenantID)
	if err != nil {
		return ErrTenantAccessDenied
	}
	if err := s.orgGate.CheckAccess(ctx, id); err != nil {
		if errors.Is(err, tenantdom.ErrOrganizationSuspended) {
			return err
		}
		if errors.Is(err, shared.ErrNotFound) {
			return ErrTenantAccessDenied
		}
		return fmt.Errorf("organization status: %w", err)
	}
	return nil
}

// SetPersonalOrganizations wires the personal organization at sign-up.
func (s *AuthService) SetPersonalOrganizations(p *PersonalOrganizations) { s.personalOrgs = p }

// SetSignupPolicy wires the platform sign-up policy (the console setting).
func (s *AuthService) SetSignupPolicy(p signupdom.PolicySource) { s.signupPolicy = p }

// SetSignupDomainPolicy wires the per-domain sign-up policy of claimed
// domains.
func (s *AuthService) SetSignupDomainPolicy(src signupdom.DomainPolicySource) { s.signupDomains = src }

// signupPolicyNow is the sign-up policy in force: the console setting clamped
// to SIGNUP_MODE when wired, else self_service only under SIGNUP_MODE=open.
func (s *AuthService) signupPolicyNow(ctx context.Context) signupdom.Policy {
	return policyOrConfig(ctx, s.signupPolicy, s.config)
}

// policyOrConfig is shared by the services that admit sign-ups.
func policyOrConfig(ctx context.Context, src signupdom.PolicySource, cfg config.AuthConfig) signupdom.Policy {
	if src != nil {
		return src.Current(ctx)
	}
	if cfg.SignupOpen() {
		return signupdom.Policy{Mode: signupdom.ModeSelfService}
	}
	return signupdom.Default()
}

// workspacesBlockedFor reports whether the organization that claims email's
// domain blocks new organizations for accounts on it. An unreadable policy
// is an error (the caller refuses).
func (s *AuthService) workspacesBlockedFor(ctx context.Context, email string) (bool, error) {
	facts, err := signupdom.FactsForEmail(ctx, s.signupDomains, email)
	if err != nil {
		s.logger.Warn("domain sign-up policy unreadable; organization creation refused", "error", err)
		return false, err
	}
	return facts.WorkspacesBlocked, nil
}

// selfServiceTenantCreation reports whether people may create their own
// organization (signup.Admit for an organization).
func (s *AuthService) selfServiceTenantCreation(ctx context.Context) bool {
	return signupdom.Admit(s.signupPolicyNow(ctx), signupdom.Identity{Intent: signupdom.IntentOrganization}).Admitted()
}

// CreateFirstTeam creates the first team for a user who has no tenants.
// This endpoint uses refresh_token for authentication since user has no access_token yet.
func (s *AuthService) CreateFirstTeam(ctx context.Context, input CreateFirstTeamInput) (*CreateFirstTeamResult, error) {
	if !s.selfServiceTenantCreation(ctx) {
		return nil, ErrTenantCreationDisabled
	}

	// Validate the refresh token JWT
	claims, err := s.tokenGenerator.ValidateRefreshToken(input.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}

	// Verify refresh token exists in database
	tokenHash := sessiondom.HashToken(input.RefreshToken)
	storedToken, err := s.refreshTokenRepo.GetByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, sessiondom.ErrRefreshTokenNotFound) {
			return nil, sessiondom.ErrRefreshTokenNotFound
		}
		return nil, fmt.Errorf("failed to get refresh token: %w", err)
	}

	if storedToken.IsUsed() {
		s.onRefreshTokenReuse(ctx, storedToken)
		return nil, sessiondom.ErrRefreshTokenRevoked
	}
	if !storedToken.IsValid() {
		return nil, sessiondom.ErrRefreshTokenRevoked
	}

	// Get the session
	sess, err := s.sessionRepo.GetByID(ctx, storedToken.SessionID())
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}
	if !sess.IsActive() {
		return nil, sessiondom.ErrSessionExpired
	}

	// Get user
	userID, err := shared.IDFromString(claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("invalid user id in token: %w", err)
	}

	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}
	// The account's domain may block new organizations for accounts on it.
	if blocked, err := s.workspacesBlockedFor(ctx, u.Email()); err != nil || blocked {
		return nil, ErrTenantCreationDisabled
	}

	// Check if user already has tenants
	existingMemberships, err := s.tenantRepo.GetUserMemberships(ctx, u.ID())
	if err != nil {
		return nil, fmt.Errorf("failed to check existing memberships: %w", err)
	}
	if len(existingMemberships) > 0 {
		return nil, fmt.Errorf("%w: user already has teams, use regular create team API", shared.ErrValidation)
	}

	// Validate slug format
	if !tenantdom.IsValidSlug(input.TeamSlug) {
		return nil, fmt.Errorf("%w: invalid slug format (use lowercase letters, numbers, and hyphens)", shared.ErrValidation)
	}

	// Check if slug already exists
	slugExists, err := s.tenantRepo.ExistsBySlug(ctx, input.TeamSlug)
	if err != nil {
		return nil, fmt.Errorf("failed to check slug existence: %w", err)
	}
	if slugExists {
		// One answer for a taken and a reserved URL: it says nothing about
		// which organizations exist.
		return nil, ErrTeamURLNotAvailable
	}

	// The instance's per-person organization cap (orgs_per_user), checked
	// before anything is spent or written and again inside the creation
	// transaction.
	var maxOwned *int
	if s.selfServiceLimits != nil {
		if err := s.selfServiceLimits.CheckOrgsPerUser(ctx, u.ID()); err != nil {
			return nil, err
		}
		if d, _, derr := s.selfServiceLimits.SelfServiceDefaults(ctx); derr == nil {
			if c := d.Get(limits.OrgsPerUser); c != limits.Unlimited {
				maxOwned = &c
			}
		}
	}

	// Create tenant
	newTenant, err := tenantdom.NewTenant(input.TeamName, input.TeamSlug, u.ID().String())
	if err != nil {
		return nil, fmt.Errorf("failed to create tenant: %w", err)
	}
	// The instance's self-service default limits, stored with the
	// organization (none unless an operator set some). Unreadable defaults
	// refuse the creation rather than create an organization without them.
	if s.selfServiceLimits != nil {
		d, _, derr := s.selfServiceLimits.SelfServiceDefaults(ctx)
		if derr != nil {
			return nil, fmt.Errorf("read self-service default limits: %w", derr)
		}
		newTenant.SetInitialLimits(limits.SelfServiceRows(newTenant.ID(), d, newTenant.CreatedAt()))
	}

	// Tenant, owner membership and owner role in one transaction, the same
	// write the other organization-creation paths use.
	membership, err := tenantdom.NewOwnerMembership(u.ID(), newTenant.ID())
	if err != nil {
		return nil, fmt.Errorf("failed to create membership: %w", err)
	}
	// Spend the refresh token before the write: of parallel calls with one
	// token only one passes, and the guard below (a lock per person, the
	// memberships counted inside the transaction) still allows exactly one
	// first team when different tokens of one person race.
	if err := s.spendRefreshToken(ctx, storedToken); err != nil {
		return nil, err
	}
	if err := s.tenantRepo.CreateWithOwnerGuarded(ctx, newTenant, membership,
		tenantdom.CreationGuard{RequireNoTeams: true, MaxOwned: maxOwned}); err != nil {
		return nil, fmt.Errorf("failed to create team: %w", err)
	}

	recordSignup(ctx, s.signups, signupevent.Event{Kind: signupevent.KindOrganizationCreated, Source: signupevent.SourceSelfService,
		Email: u.Email(), TenantID: newTenant.ID(), UserID: u.ID()})
	s.logger.Info("first team created",
		"user_id", u.ID().String(),
		"tenant_id", newTenant.ID().String(),
		"tenant_name", logger.SanitizeValue(newTenant.Name()),
	)
	s.audit(ctx, auditapp.AuditContext{
		TenantID:   newTenant.ID().String(),
		ActorID:    u.ID().String(),
		ActorEmail: u.Email(),
		ActorIP:    input.IPAddress,
		UserAgent:  input.UserAgent,
	}, auditapp.NewSuccessEvent(auditdom.ActionTenantCreated, auditdom.ResourceTypeTenant, newTenant.ID().String()).
		WithResourceName(newTenant.Name()).
		WithMessage(fmt.Sprintf("Team '%s' created", newTenant.Name())).
		WithMetadata("via", "create_first_team"))

	// The starting set picked on the form. Best effort: the organization
	// exists either way and Settings > Modules can change it later.
	if input.ModulePresetID != "" && s.presets != nil {
		pactx := auditapp.AuditContext{TenantID: newTenant.ID().String(), ActorID: u.ID().String(),
			ActorEmail: u.Email(), ActorIP: input.IPAddress, UserAgent: input.UserAgent}
		if perr := s.presets(ctx, newTenant.ID().String(), input.ModulePresetID, pactx); perr != nil {
			s.logger.Warn("apply the starting set of a new organization", "tenant_id", newTenant.ID().String(),
				"preset_id", logger.SanitizeValue(input.ModulePresetID), "error", logger.SanitizeError(perr))
		}
	}

	// The new organization may require two-factor authentication from its
	// owner: then no access token is minted. The session stays (it was valid
	// before and still opens no organization without the factor), so the
	// owner sets the factor up in place instead of signing in again.
	needsMFA := false
	if mfaErr := s.enforceMFAPolicy(ctx, sess, u.ID(), newTenant.ID().String()); mfaErr != nil {
		if !errors.Is(mfaErr, ErrMFAEnrollmentRequired) {
			return nil, mfaErr
		}
		needsMFA = true
	}

	// (The old refresh token was spent before the organization was written.)

	// Generate new refresh token
	newRefreshTokenStr, _, err := s.tokenGenerator.GenerateGlobalRefreshToken(
		u.ID().String(),
		u.Email(),
		u.Name(),
		sess.ID().String(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate refresh token: %w", err)
	}

	// Save new refresh token
	newRefreshToken, err := sessiondom.NewRefreshTokenInFamily(
		u.ID(),
		sess.ID(),
		newRefreshTokenStr,
		storedToken.Family(),
		s.config.RefreshTokenDuration,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create refresh token: %w", err)
	}
	if err := s.refreshTokenRepo.Create(ctx, newRefreshToken); err != nil {
		return nil, fmt.Errorf("failed to save refresh token: %w", err)
	}

	if needsMFA {
		return &CreateFirstTeamResult{
			RefreshToken: newRefreshTokenStr,
			MFARequired:  true,
			Tenant: TenantMembershipInfo{
				TenantID:   newTenant.ID().String(),
				TenantSlug: newTenant.Slug(),
				TenantName: newTenant.Name(),
				Role:       tenantdom.RoleOwner.String(),
			},
		}, nil
	}

	// Generate tenant-scoped access token (with database-driven permissions if available)
	// Owner gets isAdmin=true to bypass permission checks and keep JWT small (< 4KB cookie limit)
	accessToken, err := s.generateTenantScopedAccessToken(
		ctx,
		u.ID().String(),
		u.Email(),
		u.Name(),
		sess.ID().String(),
		jwt.TenantMembership{
			TenantID:   newTenant.ID().String(),
			TenantSlug: newTenant.Slug(),
			Role:       tenantdom.RoleOwner.String(),
		},
		true, // Owner is always admin - bypasses permission checks, keeps JWT small
		sess.AuthMethodFor(newTenant.ID().String()).String(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	return &CreateFirstTeamResult{
		AccessToken:  accessToken.AccessToken,
		RefreshToken: newRefreshTokenStr,
		ExpiresAt:    accessToken.ExpiresAt,
		Tenant: TenantMembershipInfo{
			TenantID:   newTenant.ID().String(),
			TenantSlug: newTenant.Slug(),
			TenantName: newTenant.Name(),
			Role:       tenantdom.RoleOwner.String(),
		},
	}, nil
}

// AcceptInvitationWithRefreshTokenInput represents the input for accepting an invitation.
type AcceptInvitationWithRefreshTokenInput struct {
	RefreshToken    string `json:"refresh_token" validate:"required"`
	InvitationToken string `json:"invitation_token" validate:"required"`
}

// AcceptInvitationWithRefreshTokenResult represents the result of accepting an invitation.
type AcceptInvitationWithRefreshTokenResult struct {
	AccessToken  string               `json:"access_token"`
	RefreshToken string               `json:"refresh_token"` // Rotated refresh token
	ExpiresAt    time.Time            `json:"expires_at"`
	Tenant       TenantMembershipInfo `json:"tenant"`
	Role         string               `json:"role"`
}

// AcceptInvitationWithRefreshToken accepts an invitation using a refresh token.
// This endpoint is for users who were invited but don't have a tenant yet,
// so they only have a refresh token (no access token).
func (s *AuthService) AcceptInvitationWithRefreshToken(ctx context.Context, input AcceptInvitationWithRefreshTokenInput) (*AcceptInvitationWithRefreshTokenResult, error) {
	// Validate the refresh token JWT
	claims, err := s.tokenGenerator.ValidateRefreshToken(input.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("invalid refresh token: %w", err)
	}

	// Verify refresh token exists in database
	tokenHash := sessiondom.HashToken(input.RefreshToken)
	storedToken, err := s.refreshTokenRepo.GetByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, sessiondom.ErrRefreshTokenNotFound) {
			return nil, sessiondom.ErrRefreshTokenNotFound
		}
		return nil, fmt.Errorf("failed to get refresh token: %w", err)
	}

	if storedToken.IsUsed() {
		s.onRefreshTokenReuse(ctx, storedToken)
		return nil, sessiondom.ErrRefreshTokenRevoked
	}
	if !storedToken.IsValid() {
		return nil, sessiondom.ErrRefreshTokenRevoked
	}

	// Get the session
	sess, err := s.sessionRepo.GetByID(ctx, storedToken.SessionID())
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}
	if !sess.IsActive() {
		return nil, sessiondom.ErrSessionExpired
	}

	// Get user
	userID, err := shared.IDFromString(claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("invalid user id in token: %w", err)
	}

	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	// The acceptance itself is the organization's: who may be invited, the
	// invitee's classification, the inviter's authority now, seats and the
	// audit (TenantService.AcceptInvitation), exactly as for a signed-in
	// acceptance.
	if s.invitationAcceptor == nil {
		return nil, errors.New("invitation acceptance is not configured")
	}
	membership, err := s.invitationAcceptor.AcceptInvitation(ctx, input.InvitationToken, u.ID(), u.Email(),
		auditapp.AuditContext{ActorID: u.ID().String(), ActorEmail: u.Email()})
	if err != nil {
		return nil, err
	}

	// Get the tenant info
	t, err := s.tenantRepo.GetByID(ctx, membership.TenantID())
	if err != nil {
		return nil, fmt.Errorf("failed to get tenant: %w", err)
	}

	// The token minted below obeys the organization's sign-in policies like
	// any other: SSO enforcement, required 2FA, personal accounts, and 2FA for
	// a privileged outside member. When one refuses, the person has joined but
	// gets no token yet; they meet the requirement (for example set up 2FA)
	// and sign in to the organization.
	// An invitation token is not mailbox proof (its holder can be anyone who
	// saw the link), so an organization that requires verified e-mail still
	// refuses the token until the address is verified.
	if err := s.enforceEmailVerificationPolicy(ctx, u, t.ID().String()); err != nil {
		return nil, err
	}
	if err := s.enforceSSOPolicy(ctx, sess, t.ID().String(), membership.Role().String(), admitMint); err != nil {
		return nil, err
	}
	// Another organization's identity provider never stands in for the
	// account's own sign-in here (idp_binding.go).
	if err := s.enforceIdPBindingPolicy(ctx, sess, u.ID(), t.ID().String()); err != nil {
		return nil, err
	}
	if err := s.enforceMFAPolicy(ctx, sess, u.ID(), t.ID().String()); err != nil {
		return nil, err
	}
	if err := s.enforcePersonalPolicy(ctx, sess, u.ID(), t.ID().String()); err != nil {
		return nil, err
	}
	if err := s.enforceOutsidePrivilegePolicy(ctx, sess, u.ID(), t.ID().String()); err != nil {
		return nil, err
	}

	s.logger.Info("invitation accepted with refresh token",
		"user_id", u.ID().String(),
		"tenant_id", t.ID().String(),
	)

	// Determine if user is admin (only owner/admin bypass permissions)
	isAdminRole := membership.Role() == tenantdom.RoleOwner || membership.Role() == tenantdom.RoleAdmin

	// Mint the access token before the refresh token is spent: a refusal
	// here (for example the organization was suspended a moment ago) must
	// leave the person a usable session, not a spent token whose next use
	// reads as theft and ends the session.
	accessToken, err := s.generateTenantScopedAccessToken(
		ctx,
		u.ID().String(),
		u.Email(),
		u.Name(),
		sess.ID().String(),
		jwt.TenantMembership{
			TenantID:   t.ID().String(),
			TenantSlug: t.Slug(),
			Role:       membership.Role().String(),
		},
		isAdminRole,
		s.authMethodAt(ctx, sess, u.ID(), t.ID().String()).String(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	// Mark old refresh token as used (token rotation)
	if err := s.spendRefreshToken(ctx, storedToken); err != nil {
		return nil, err
	}
	newRefreshTokenStr, err := s.issueSuccessorRefreshToken(ctx, u.ID().String(), u.Email(), u.Name(), sess.ID().String(), storedToken)
	if err != nil {
		return nil, err
	}

	return &AcceptInvitationWithRefreshTokenResult{
		AccessToken:  accessToken.AccessToken,
		RefreshToken: newRefreshTokenStr,
		ExpiresAt:    accessToken.ExpiresAt,
		Tenant: TenantMembershipInfo{
			TenantID:   t.ID().String(),
			TenantSlug: t.Slug(),
			TenantName: t.Name(),
			Role:       membership.Role().String(),
		},
		Role: membership.Role().String(),
	}, nil
}

// generateTenantScopedAccessToken generates an access token for a user in a tenant.
// If roleService is available and user has roles in user_roles table, it fetches permissions from the database.
// Otherwise, it falls back to hardcoded role-permission mappings based on membership.Role.
func (s *AuthService) generateTenantScopedAccessToken(
	ctx context.Context,
	userID, email, name, sessionID string,
	membership jwt.TenantMembership,
	isAdmin bool,
	authMethod string,
) (*jwt.TenantScopedAccessToken, error) {
	// Backstop for every mint path: never a token for a suspended
	// organization (the callers check earlier, before any side effect).
	if err := s.organizationOpen(ctx, membership.TenantID); err != nil {
		return nil, err
	}
	// Current permission version, stamped into the token so the permission-sync
	// middleware can detect a post-issuance role change (AUTHZ-3).
	permVersion := s.currentPermVersion(ctx, membership.TenantID, userID)

	// If roleService is available, try to get permissions from database
	if s.roleService != nil {
		permissions, err := s.roleService.GetUserPermissions(ctx, membership.TenantID, userID)
		//nolint:gocritic // if-else chain is clearer for error handling with fallthrough
		if err != nil {
			s.logger.Warn("failed to get user permissions from database, falling back to role mapping",
				"error", err,
				"user_id", userID,
				"tenant_id", membership.TenantID,
			)
			// Fall through to use hardcoded mapping
		} else if len(permissions) > 0 {
			// Only use database permissions if we actually have some.
			// membership.Role stays the team role resolved from the system
			// roles (owner/admin/member/viewer); RBAC role slugs used to
			// replace it, and a custom role could be named "owner" (audit F1).
			s.logger.Debug("using database permissions",
				"user_id", userID,
				"tenant_id", membership.TenantID,
				"permissions_count", len(permissions),
			)

			return s.tokenGenerator.GenerateTenantScopedAccessTokenWithPermissions(
				userID, email, name, sessionID,
				membership,
				permissions,
				isAdmin,
				permVersion,
				authMethod,
			)
		} else {
			s.logger.Debug("no permissions found in database, falling back to role mapping",
				"user_id", userID,
				"tenant_id", membership.TenantID,
				"role", membership.Role,
			)
		}
	}

	// Fallback to hardcoded role-permission mapping
	s.logger.Debug("using hardcoded role-permission mapping",
		"user_id", userID,
		"tenant_id", membership.TenantID,
		"role", membership.Role,
	)
	return s.tokenGenerator.GenerateTenantScopedAccessToken(
		userID, email, name, sessionID,
		membership,
		isAdmin,
		permVersion,
		authMethod,
	)
}

// dummyPasswordHash returns a hash of a random secret, made with the same
// hasher (and cost) as real passwords. Verifying a login password against it
// costs what a real wrong-password check costs, so the user-not-found and
// existing-email paths cannot be told apart by latency. It is generated on
// first use (no hash literal in the source, and it follows any cost change).
func (s *AuthService) dummyPasswordHash() string {
	s.dummyHashOnce.Do(func() {
		secret, err := password.GenerateSecureToken(32)
		if err == nil {
			s.dummyHash, err = s.passwordHasher.Hash(secret)
		}
		if err != nil {
			s.logger.Error("could not create the constant-time dummy password hash", "error", err)
		}
	})
	return s.dummyHash
}

// disposableEmail reports whether email is on a disposable-address service.
func disposableEmail(email string) bool {
	at := strings.LastIndex(email, "@")
	return at >= 0 && emaildomain.IsDisposable(email[at+1:])
}

// recordLoginFailure counts a refused password sign-in by reason, for the
// operator's login-failure alert (credential stuffing shows as a spike of
// invalid_credentials). Only the reason is recorded: never the email or IP.
func recordLoginFailure(err error) {
	if err == nil {
		return
	}
	reason := "other"
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		reason = "invalid_credentials"
	case errors.Is(err, ErrAccountLocked):
		reason = "locked"
	case errors.Is(err, ErrAccountSuspended):
		reason = "suspended"
	}
	metrics.LoginFailuresTotal.WithLabelValues(reason).Inc()
}

// lookupByTokenWithPaddedFallback looks a user up by the hash of an emailed
// token. New tokens are unpadded base64url; tokens issued earlier were padded
// and mail clients may have stripped the trailing "=", so a miss retries once
// with the "=" restored.
func (s *AuthService) lookupByTokenWithPaddedFallback(token string, get func(hash string) (*userdom.User, error)) (*userdom.User, error) {
	u, err := get(crypto.HashToken(token))
	if err == nil {
		return u, nil
	}
	if padded, ok := crypto.PaddedTokenVariant(token); ok {
		if u2, err2 := get(crypto.HashToken(padded)); err2 == nil {
			return u2, nil
		}
	}
	return nil, err
}
