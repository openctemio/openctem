// Package adminconsole implements the platform admin console session
// (RFC-022, docs/rfcs/RFC-022-platform-admin-console.md).
//
// A platform administrator is a normal user account with a system-level
// role: it signs in on the same /login page as everyone else, then this
// service opens a console session after a mandatory TOTP code. admin_users holds the role, the TOTP secret and the audit trail,
// linked to the users row. Only a password sign-in can open the console: no
// organization's SSO/SAML identity provider can authenticate an administrator.
//
// The console session is the only way to authenticate as an administrator:
// there are no admin API keys, so every admin action has passed the TOTP step.
package adminconsole

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/openctemio/openctem/server/internal/app/answerfloor"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/totp"
)

// Audit actions written to admin_audit_logs.
const (
	ActionLogin          = "console.login"
	ActionSessionEvicted = "console.session_evicted"
	ActionLoginFailed    = "console.login_failed"
	// ActionInvitationLinkDisclosed: the console showed an invitation link to the provisioner (no e-mail).
	ActionInvitationLinkDisclosed = "admin.invitation_link_disclosed"
	ActionMFAEnrolled             = "console.mfa_enrolled"
	ActionMFAFailed               = "console.mfa_failed"
	ActionLogout                  = "console.logout"
	ActionAdminProvisioned        = "console.admin_provisioned"
	ActionPasswordChanged         = "console.password_changed"
	ActionCredentialsReset        = "console.credentials_reset"
	ActionStepUp                  = "console.step_up"
	ActionStepUpFailed            = "console.step_up_failed"
	// ActionSessionsEndedByAccount: the linked account's credentials changed
	// outside the console (password reset, two-step reset), which ended every
	// console session of the administrator.
	ActionSessionsEndedByAccount = "console.sessions_ended_by_account"
)

// StatusSignedIn is the IdP callback outcome when the IdP's MFA was trusted
// and a verified session was issued directly.
const StatusSignedIn LoginStatus = "signed_in"

// Issuer is the account label shown in authenticator apps.
var Issuer = brand.DefaultName + " Admin"

// EnrolmentIssuer is the issuer label of a NEW console authenticator entry:
// the console label and the host administrators sign in to, e.g.
// "OpenCTEM Admin (admin.example.com)". Someone who administers two
// installations then sees two entries they can tell apart. Existing entries
// keep the label they were created with and their secret is untouched. Only
// the hostname is used (a port or colon would split the otpauth label); an
// empty or unusable URL leaves the plain label.
func EnrolmentIssuer(label, consoleURL string) string {
	label = strings.TrimSpace(label)
	if label == "" {
		label = Issuer
	}
	u, err := url.Parse(strings.TrimSpace(consoleURL))
	if err != nil {
		return label
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || strings.ContainsAny(host, ":()") {
		return label
	}
	return label + " (" + host + ")"
}

// touchInterval throttles last_seen_at writes to one per minute per session.
const touchInterval = time.Minute

// LoginStatus tells the caller what the second step is.
type LoginStatus string

const (
	// StatusMFARequired: enter the code from the enrolled authenticator.
	StatusMFARequired LoginStatus = "mfa_required"
	// StatusMFAEnrollment: MFA is not set up yet; scan the secret, then enter a code.
	StatusMFAEnrollment LoginStatus = "mfa_enrollment_required"
)

// LoginResult is the outcome of a successful password step.
type LoginResult struct {
	Status LoginStatus
	// PendingToken authorizes only the TOTP step; it expires after PendingMFATTL.
	PendingToken string
	// OTPAuthURI and Secret are set only for StatusMFAEnrollment.
	OTPAuthURI string
	Secret     string
	// SetupToken is for the browser that is shown Secret: with it the next
	// sign-in shows the same one (ClientInfo.SetupToken).
	SetupToken string
	// Methods lists the second factors this administrator may use, WebAuthn
	// first (MethodWebAuthn, MethodTOTP, MethodRecoveryCode).
	Methods []string
	// AccountCodeRequired (enrolment only): the administrator was promoted
	// from an existing account, so the enrolment also needs a fresh code from
	// that account's own authenticator app (promotion.go).
	AccountCodeRequired bool
}

// ClientInfo is recorded on sessions and audit entries.
type ClientInfo struct {
	IP        string
	UserAgent string
	// SetupToken is the browser's proof that it was already shown the
	// authenticator secret that waits for its first code (a cookie, set by
	// the two sign-in routes only). Never recorded.
	SetupToken string
	// DeviceToken is the browser's known-browser cookie: it says which count
	// a password try goes into. Never recorded.
	DeviceToken string
}

// SetupTokenTTL is how long the same browser may be shown the secret of an
// unfinished authenticator setup again.
const SetupTokenTTL = 15 * time.Minute

// Service implements console authentication.
type Service struct {
	admins    admin.Repository
	console   admin.ConsoleRepository
	audit     admin.AuditLogRepository
	encryptor crypto.Encryptor
	log       *logger.Logger
	accounts  AccountDirectory
	now       func() time.Time
	// answers is the shortest time of a refused sign-in.
	answers *answerfloor.Floor
	// enrolIssuer labels new authenticator entries ("" = Issuer).
	enrolIssuer string
	// invites delivers a new administrator's set-password link (invitation.go).
	invites InvitationMailer

	// supportSessions ends a console session's support sessions at sign-out;
	// nil when support access is not wired.
	supportSessions SupportSessionEnder

	// Platform identity provider (RFC-022 revision 4); nil when not wired.
	idps admin.PlatformIdPRepository
	oidc OIDCProvider
	// notifier tells the other administrators about a break-glass sign-in.
	notifier BreakGlassNotifier

	// Console WebAuthn (webauthn.go); nil when ADMIN_PUBLIC_URL resolves to
	// no usable origin.
	webauthn *webauthn.WebAuthn
	factors  admin.FactorRepository
	settings platformsetting.Repository
	// grace is how long TOTP-only administrators keep TOTP after "require
	// WebAuthn" is switched on (0: admin.DefaultWebAuthnGrace).
	grace time.Duration
	// factorCache memoizes the enrollment gate's FactorStatus (webauthn.go).
	factorMu    sync.Mutex
	factorCache map[string]factorCacheEntry
	// factorNotifier emails an administrator about their own factor changes.
	factorNotifier FactorChangeNotifier
	// rosterNotifier tells the other administrators when someone changes who
	// may administer the platform, or how they sign in (roster_notice.go).
	rosterNotifier RosterChangeNotifier

	// Promotions of existing accounts (promotion.go); nil when not wired.
	promotions    admin.PromotionRepository
	promoAccounts PromotionAccounts
	promoMailer   PromotionMailer
}

// SignedInUser is the account whose password the console just checked.
type SignedInUser struct {
	UserID shared.ID
	Email  string
	Name   string
	// Active is false for suspended or deactivated user accounts.
	Active bool
}

// AccountDirectory is the tenant-user side the console needs: who is signed in
// behind a refresh token, and creating an account for a new administrator.
// Implemented over the auth service in the composition root.
type AccountDirectory interface {
	// VerifyPassword checks an account's email and password as a sign-in
	// does (lockout, enumeration-safe), without opening a /login session. A
	// wrong password or an unknown email is admin.ErrInvalidCredentials; a
	// locked account admin.ErrAccountLocked. Only a local password account
	// can pass: an organization's SSO never authenticates an administrator.
	VerifyPassword(ctx context.Context, email, password string, client ClientInfo) (*SignedInUser, error)
	// RecordSignIn records a sign-in that passed every step and returns the
	// browser's new known-browser cookie. Never called at the password step.
	RecordSignIn(ctx context.Context, userID shared.ID, client ClientInfo) string
	// RecordPasswordFailure counts a refused sign-in like a wrong password.
	// The console calls it when a correct password is still refused (the
	// organization requires the identity provider), so the refusal cannot be
	// told from a wrong one.
	RecordPasswordFailure(ctx context.Context, userID shared.ID, client ClientInfo)
	// CreateInvitedAccount creates a new local account with no password and a
	// single-use set-password token valid for ttl (see invitation.go). It
	// returns admin.ErrEmailHasAccount when the email already has an account:
	// an existing account is never linked, because whoever registered it (with
	// self-registration, possibly an attacker who guessed the email) owns its
	// password and would become the administrator.
	CreateInvitedAccount(ctx context.Context, email, name string, ttl time.Duration) (userID shared.ID, inv Invitation, err error)
	// AccountActive reports whether the linked account is active (not suspended,
	// deactivated or removed); a temporary sign-in pause keeps it active.
	AccountActive(ctx context.Context, userID shared.ID) (bool, error)
	// ChangePassword changes the account's password after checking the current
	// one, and ends all of its /login sessions.
	ChangePassword(ctx context.Context, userID shared.ID, current, next string) error
}

// NewService creates the console authentication service.
func NewService(
	admins admin.Repository,
	console admin.ConsoleRepository,
	audit admin.AuditLogRepository,
	encryptor crypto.Encryptor,
	accounts AccountDirectory,
	log *logger.Logger,
) *Service {
	if _, noop := encryptor.(*crypto.NoOpEncryptor); noop {
		log.Warn("APP_ENCRYPTION_KEY is not set: admin console TOTP secrets will be stored unencrypted (development only)")
	}
	return &Service{
		admins:    admins,
		console:   console,
		audit:     audit,
		encryptor: encryptor,
		accounts:  accounts,
		log:       log.With("service", "admin_console"),
		now:       time.Now,
		answers:   answerfloor.New(answerfloor.SignIn),
	}
}

func newToken() (token, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate session token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(buf)
	return token, hashToken(token), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Start opens the TOTP step of a console session from the account's own email
// and password, entered on the console's sign-in page (its own origin; the
// tenant /login session plays no part). It succeeds only for a local password
// account linked to an active, unlocked administrator; a wrong password and an
// unknown email answer the same, and so do an account that is not an
// administrator, an inactive or locked one (all admin.ErrInvalidCredentials, the
// real reason only in the audit record), so the sign-in is not an oracle for a
// tenant account's password. On first use it issues a fresh TOTP secret to
// enroll; the secret becomes active only once a code from it is verified.
//
// A right password that is still refused answers no sooner than the floor after
// it was checked, like a wrong one, which the account side holds back.
func (s *Service) Start(ctx context.Context, email, password string, client ClientInfo) (*LoginResult, error) {
	result, checked, err := s.start(ctx, email, password, client)
	if err != nil {
		s.answers.Hold(ctx, checked)
	}
	return result, err
}

// start is Start without the wait. checked is when the right password was
// checked, zero when it was not right.
func (s *Service) start(ctx context.Context, email, password string, client ClientInfo) (result *LoginResult, checked time.Time, err error) {
	// Sessions carry an absolute expiry; sweep dead rows here (an indexed delete)
	// instead of running a dedicated background job for a low-volume table.
	if _, err := s.console.DeleteExpiredSessions(ctx, s.now()); err != nil {
		s.log.Warn("purge expired admin sessions", "error", err)
	}

	if strings.TrimSpace(email) == "" || password == "" {
		return nil, checked, admin.ErrInvalidCredentials
	}
	u, err := s.accounts.VerifyPassword(ctx, email, password, client)
	if err != nil {
		return nil, checked, admin.ErrInvalidCredentials
	}
	checked = s.answers.Now()
	if !u.Active {
		return nil, checked, admin.ErrInvalidCredentials
	}
	a, err := s.admins.GetByUserID(ctx, u.UserID)
	if admin.IsAdminNotFound(err) && s.promotions != nil {
		// An account that accepted a promotion becomes an administrator on
		// its first console sign-in (promotion.go).
		s.linkAcceptedPromotions(ctx, &u.UserID)
		a, err = s.admins.GetByUserID(ctx, u.UserID)
	}
	if err != nil {
		if admin.IsAdminNotFound(err) {
			return nil, checked, admin.ErrInvalidCredentials
		}
		return nil, checked, fmt.Errorf("start console session: %w", err)
	}
	if !a.IsActive() || a.IsLocked() {
		s.record(ctx, a, ActionLoginFailed, client, "inactive or locked")
		return nil, checked, admin.ErrInvalidCredentials
	}
	if err := s.checkPasswordPathAllowed(ctx, a); err != nil {
		if errors.Is(err, admin.ErrIdPSignInRequired) {
			// A refused sign-in is a failure: it counts toward the lockout
			// and never clears it.
			s.accounts.RecordPasswordFailure(ctx, u.UserID, client)
			s.record(ctx, a, ActionLoginFailed, client, "identity provider sign-in required")
			// The caller sees the same answer as a wrong password: a distinct
			// refusal would tell a guesser the password was right. The sign-in
			// page learns that the identity provider is required from the
			// public policy endpoint, not from this response.
			return nil, checked, admin.ErrInvalidCredentials
		}
		return nil, checked, err
	}
	result, err = s.beginSecondFactor(ctx, a, admin.AuthMethodPassword, client)
	return result, checked, err
}

// checkPasswordPathAllowed refuses the local password path for a
// non-break-glass administrator while "require IdP" is in force.
func (s *Service) checkPasswordPathAllowed(ctx context.Context, a *admin.AdminUser) error {
	if a.IsBreakGlass() {
		return nil
	}
	p, err := s.platformIdP(ctx)
	if err != nil {
		return fmt.Errorf("read sign-in policy: %w", err)
	}
	if p.Enforced() {
		return admin.ErrIdPSignInRequired
	}
	return nil
}

// beginSecondFactor issues a pending session for the TOTP step and, on first
// use, a TOTP secret to enroll (enrolmentSecret). authMethod records how the first factor
// was proven and carries over to the verified session.
func (s *Service) beginSecondFactor(ctx context.Context, a *admin.AdminUser, authMethod string, client ClientInfo) (*LoginResult, error) {
	return s.beginSecondFactorBinding(ctx, a, authMethod, client, "", "")
}

// beginSecondFactorBinding is beginSecondFactor for a first IdP sign-in: the
// pending session carries the IdP identity (issuer, subject) that is bound
// only when the second factor succeeds (bindPendingIdP).
func (s *Service) beginSecondFactorBinding(ctx context.Context, a *admin.AdminUser, authMethod string, client ClientInfo, idpIssuer, idpSubject string) (*LoginResult, error) {
	creds, err := s.console.GetCredentials(ctx, a.ID())
	if err != nil && !errors.Is(err, admin.ErrCredentialsNotFound) {
		return nil, fmt.Errorf("start console session: %w", err)
	}
	if creds == nil {
		creds = &admin.Credentials{AdminID: a.ID()}
	}

	st, err := s.FactorStatus(ctx, a)
	if err != nil {
		return nil, fmt.Errorf("start console session: %w", err)
	}

	pending, err := s.createSession(ctx, &admin.Session{
		AdminID: a.ID(), MFAVerified: false, AuthMethod: authMethod,
		PendingIdPIssuer: idpIssuer, PendingIdPSubject: idpSubject,
	}, admin.PendingMFATTL, client)
	if err != nil {
		return nil, err
	}
	// An administrator who holds an authenticator or an enrolled TOTP proves
	// it; only one with neither is issued a TOTP secret to enroll.
	if creds.MFAEnabled || st.WebAuthnCount > 0 {
		return &LoginResult{Status: StatusMFARequired, PendingToken: pending, Methods: signInMethods(st)}, nil
	}

	secret, err := s.enrolmentSecret(ctx, creds, client.SetupToken)
	if err != nil {
		return nil, err
	}
	setupToken, err := totp.SetupToken(secret)
	if err != nil {
		return nil, err
	}
	return &LoginResult{
		SetupToken:          setupToken,
		Status:              StatusMFAEnrollment,
		PendingToken:        pending,
		OTPAuthURI:          totp.URI(secret, s.enrolmentIssuer(), a.Email()),
		Secret:              secret,
		Methods:             []string{MethodTOTP},
		AccountCodeRequired: s.promotedOrUnknown(ctx, a),
	}, nil
}

// enrolmentSecret is the secret a first setup shows: the stored one when
// setupToken proves that this browser was already shown it in the last
// SetupTokenTTL, so that a page load does not make the entry just scanned
// useless, and a new one for everybody else. Whoever has only the first factor
// never sees a secret somebody else is about to confirm
// (docs/specs/authenticator-setup-keeps-its-code.md).
func (s *Service) enrolmentSecret(ctx context.Context, creds *admin.Credentials, setupToken string) (string, error) {
	if setupToken != "" && !creds.MFAEnabled && creds.MFASecretEncrypted != "" && s.now().Sub(creds.UpdatedAt) <= SetupTokenTTL {
		// An unreadable secret (another key) is replaced below.
		if secret, err := s.encryptor.DecryptString(creds.MFASecretEncrypted); err == nil && totp.VerifySetupToken(secret, setupToken) {
			return secret, nil
		}
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		return "", err
	}
	enc, err := s.encryptor.EncryptString(secret)
	if err != nil {
		return "", fmt.Errorf("encrypt mfa secret: %w", err)
	}
	creds.MFASecretEncrypted = enc
	creds.MFAEnabled = false
	creds.MFALastStep = 0
	if err := s.console.SaveCredentials(ctx, creds); err != nil {
		return "", err
	}
	return secret, nil
}

// SetEnrolmentIssuer sets the label of new authenticator entries (see
// EnrolmentIssuer). Existing entries are not affected.
func (s *Service) SetEnrolmentIssuer(label string) { s.enrolIssuer = label }

func (s *Service) enrolmentIssuer() string {
	if s.enrolIssuer == "" {
		return Issuer
	}
	return s.enrolIssuer
}

// VerifyMFA completes a login: it checks the TOTP code against the pending
// session and, on success, replaces it with a verified session. Wrong codes
// count toward the same lockout as wrong passwords.
func (s *Service) VerifyMFA(ctx context.Context, pendingToken, code string, client ClientInfo) (string, *admin.AdminUser, error) {
	return s.VerifyMFAWithAccountCode(ctx, pendingToken, code, "", client)
}

// VerifyMFAWithAccountCode is VerifyMFA with accountCode, a fresh code from
// the linked account's own authenticator app. Only the first enrolment of a
// promoted administrator needs it (admin.ErrPromotionAccountCodeRequired
// without it): whoever holds only the account's inbox (a password reset) or
// an identity provider token for its address cannot enroll the console
// factor first.
func (s *Service) VerifyMFAWithAccountCode(ctx context.Context, pendingToken, code, accountCode string, client ClientInfo) (string, *admin.AdminUser, error) {
	sess, a, err := s.pendingSession(ctx, pendingToken)
	if err != nil {
		return "", nil, err
	}
	now := s.now()
	st, err := s.FactorStatus(ctx, a)
	if err != nil {
		return "", nil, err
	}
	if !st.TOTPAllowed() {
		// "require WebAuthn": this administrator holds an authenticator, and a
		// TOTP code can be relayed by a phishing proxy.
		return "", nil, admin.ErrWebAuthnRequired
	}
	creds, err := s.console.GetCredentials(ctx, a.ID())
	if err != nil || creds.MFASecretEncrypted == "" {
		return "", nil, admin.ErrInvalidMFACode
	}
	if !creds.MFAEnabled && s.promotedOrUnknown(ctx, a) {
		if err := s.checkAccountCode(ctx, a, accountCode, client); err != nil {
			return "", nil, err
		}
	}
	secret, err := s.encryptor.DecryptString(creds.MFASecretEncrypted)
	if err != nil {
		return "", nil, fmt.Errorf("decrypt mfa secret: %w", err)
	}

	step, ok := totp.Verify(secret, code, now)
	if ok {
		// Reject a code whose step was already used (replay), atomically.
		ok, err = s.console.AdvanceMFAStep(ctx, a.ID(), step)
		if err != nil {
			return "", nil, err
		}
	}
	if !ok {
		s.recordFailure(ctx, a, client, ActionMFAFailed, "wrong or reused code")
		return "", nil, admin.ErrInvalidMFACode
	}

	if !creds.MFAEnabled {
		creds.MFAEnabled = true
		creds.MFALastStep = step
		if err := s.console.SaveCredentials(ctx, creds); err != nil {
			return "", nil, err
		}
		s.record(ctx, a, ActionMFAEnrolled, client, "")
	}
	return s.completeSecondFactor(ctx, sess, a, client, "")
}

// RememberSignIn records a finished console sign-in of a and returns the
// browser's new known-browser cookie, or "" when there is none to set.
func (s *Service) RememberSignIn(ctx context.Context, a *admin.AdminUser, client ClientInfo) string {
	if s == nil || a == nil || a.UserID() == nil {
		return ""
	}
	return s.accounts.RecordSignIn(ctx, *a.UserID(), client)
}

// StepUp re-confirms the signed-in administrator with a fresh code from the
// console authenticator before an irreversible action (purpose names it in the
// admin audit log). The console session alone is not enough: it may be hours
// old, or opened through the platform identity provider without this
// authenticator. A code can be used once (the same replay guard as sign-in), and
// a wrong code counts toward the same lockout as a wrong password.
func (s *Service) StepUp(ctx context.Context, a *admin.AdminUser, code, purpose string, client ClientInfo) error {
	if a == nil {
		return admin.ErrInvalidMFACode
	}
	st, err := s.FactorStatus(ctx, a)
	if err != nil {
		return err
	}
	if !st.TOTPAllowed() {
		return admin.ErrWebAuthnRequired
	}
	creds, err := s.console.GetCredentials(ctx, a.ID())
	if err != nil || !creds.MFAEnabled || creds.MFASecretEncrypted == "" {
		return admin.ErrStepUpUnavailable
	}
	secret, err := s.encryptor.DecryptString(creds.MFASecretEncrypted)
	if err != nil {
		return fmt.Errorf("decrypt mfa secret: %w", err)
	}
	step, ok := totp.Verify(secret, code, s.now())
	if ok {
		ok, err = s.console.AdvanceMFAStep(ctx, a.ID(), step)
		if err != nil {
			return err
		}
	}
	if !ok {
		s.recordFailure(ctx, a, client, ActionStepUpFailed, "wrong or reused code for "+purpose)
		return admin.ErrInvalidMFACode
	}
	s.recordNote(ctx, a, ActionStepUp, client, purpose)
	return nil
}

// ConfirmProtected is the step-up gate of a protected console action, for the
// route-level middleware. Within admin.StepUpWindow of the session's last
// confirmation the action passes without a code (the action itself is still
// audited by its route). Otherwise a fresh code is checked exactly like
// StepUp, and on success the session's window restarts. No code outside the
// window is ErrStepUpRequired; a session that is not a verified console
// session never passes.
func (s *Service) ConfirmProtected(ctx context.Context, a *admin.AdminUser, sess *admin.Session, code, purpose string, client ClientInfo) error {
	if a == nil || sess == nil || !sess.MFAVerified || sess.AdminID != a.ID() {
		return admin.ErrStepUpRequired
	}
	now := s.now()
	fresh := admin.FreshStepUpRequired(ctx)
	if code == "" {
		if fresh {
			// A security-key confirmation given just now for this action,
			// spent by it.
			ok, bound, err := s.console.ConsumeSessionFreshStepUp(ctx, sess.ID, purpose, admin.StepUpTarget(ctx), now.Add(-admin.FreshStepUpWindow))
			if err != nil {
				return err
			}
			if ok {
				if bound {
					admin.RecordPaidByUnlock(ctx)
				}
				if admin.FreshStepUpOpensWindow(ctx) {
					s.openStepUpWindow(ctx, sess, now)
				}
				return nil
			}
			return admin.ErrStepUpRequired
		}
		if sess.SteppedUp(now) {
			return nil
		}
		return admin.ErrStepUpRequired
	}
	if err := s.StepUp(ctx, a, code, purpose, client); err != nil {
		return err
	}
	if fresh {
		// A code is fresh by itself and opens no window, except for the
		// action that is the gateway to the others (elevation).
		if admin.FreshStepUpOpensWindow(ctx) {
			s.openStepUpWindow(ctx, sess, now)
		}
		return nil
	}
	s.openStepUpWindow(ctx, sess, now)
	return nil
}

// openStepUpWindow restarts the session's step-up window. A failure is not
// fatal: the code was valid and is spent, this action goes ahead and the next
// one asks again.
func (s *Service) openStepUpWindow(ctx context.Context, sess *admin.Session, now time.Time) {
	if err := s.console.MarkSessionStepUp(ctx, sess.ID, now); err != nil {
		s.log.Warn("record console step-up window", "error", err)
	}
}

// openVerifiedSession issues a verified console session and records the
// sign-in. A break-glass sign-in is alerted every time.
func (s *Service) openVerifiedSession(ctx context.Context, a *admin.AdminUser, authMethod string, client ClientInfo, note string) (string, error) {
	token, err := s.newSession(ctx, a.ID(), true, admin.SessionTTL, authMethod, client)
	if err != nil {
		return "", err
	}
	// A new verified session ends the oldest beyond the cap, so a stolen
	// token cannot sit beside an unbounded number of live ones.
	if n, err := s.console.EndOldestVerifiedSessions(ctx, a.ID(), admin.MaxVerifiedSessions); err != nil {
		s.log.Warn("end oldest admin console sessions", "error", err)
	} else if n > 0 {
		s.recordNote(ctx, a, ActionSessionEvicted, client,
			fmt.Sprintf("ended %d older session(s): at most %d verified sessions per administrator", n, admin.MaxVerifiedSessions))
	}
	// The first sign-in of an invited administrator is told to the others, so
	// an account nobody expected to be used is noticed at once.
	if a.LastUsedAt() == nil {
		s.NotifyRosterChange(ctx, a, RosterAdminFirstSignIn,
			fmt.Sprintf("signed in to the console for the first time as %s", roleLabel(a.Role())), client)
	}
	// A promoted administrator's every console sign-in is announced: their
	// account is also an everyday sign-in, more exposed than a dedicated one.
	if a.LastUsedAt() != nil && s.promotions != nil {
		if promoted, perr := s.IsPromotedAdmin(ctx, a); perr != nil || promoted {
			s.NotifyRosterChange(ctx, a, RosterPromotedSignIn,
				"signed in to the console (an administrator promoted from an existing account)", client)
		}
	}
	// Compared with the last address before RecordUsage replaces it.
	s.noteSignInNetwork(ctx, a, client)
	if err := s.admins.RecordUsage(ctx, a.ID(), client.IP); err != nil {
		s.log.Warn("record admin console usage", "error", err)
	}
	s.recordNote(ctx, a, ActionLogin, client, note)
	if a.IsBreakGlass() {
		s.alertBreakGlass(ctx, a, client)
	}
	return token, nil
}

func sessionAuthMethod(sess *admin.Session) string {
	if sess.AuthMethod == admin.AuthMethodIdP {
		return admin.AuthMethodIdP
	}
	return admin.AuthMethodPassword
}

// Authenticate resolves a verified session token to its admin. It is what the
// admin auth middleware calls for cookie-authenticated requests.
func (s *Service) Authenticate(ctx context.Context, token string) (*admin.AdminUser, error) {
	a, _, err := s.AuthenticateSession(ctx, token)
	return a, err
}

// AuthenticateSession is Authenticate that also returns the session (how it
// was authenticated), for the password-change gate.
func (s *Service) AuthenticateSession(ctx context.Context, token string) (*admin.AdminUser, *admin.Session, error) {
	if token == "" {
		return nil, nil, admin.ErrSessionNotFound
	}
	sess, err := s.console.GetSessionByTokenHash(ctx, hashToken(token))
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	if !sess.Usable(now) {
		_ = s.console.DeleteSession(ctx, sess.ID)
		return nil, nil, admin.ErrSessionNotFound
	}
	a, err := s.admins.GetByID(ctx, sess.AdminID)
	if err != nil {
		return nil, nil, admin.ErrSessionNotFound
	}
	if !a.IsActive() || a.IsLocked() || !s.accountActive(ctx, a) {
		_ = s.console.DeleteSessionsForAdmin(ctx, a.ID())
		return nil, nil, admin.ErrSessionNotFound
	}
	// A background refresh authenticates but is not activity: only what the
	// administrator does keeps the session from idling out.
	if !admin.IsBackgroundRequest(ctx) && now.Sub(sess.LastSeenAt) >= touchInterval {
		if err := s.console.TouchSession(ctx, sess.ID, now); err != nil {
			s.log.Warn("touch admin session", "error", err)
		}
	}
	sess.AuthMethod = sessionAuthMethod(sess)
	sess.EnrollmentRequired = s.enrollmentRequired(ctx, a)
	return a, sess, nil
}

// accountActive reports whether the administrator's linked account is still
// active. Suspending or deactivating the account ends console access on the
// next request, not when the console session expires. An unlinked
// administrator has no way in.
func (s *Service) accountActive(ctx context.Context, a *admin.AdminUser) bool {
	if a.UserID() == nil {
		return false
	}
	ok, err := s.accounts.AccountActive(ctx, *a.UserID())
	if err != nil {
		s.log.Warn("check administrator account", "error", err)
		return false
	}
	return ok
}

// ChangePassword changes the signed-in administrator's own password (the
// linked account's). Every /login session of the account and every console
// session of the administrator ends, so the change also evicts anyone else
// who knew the old password.
func (s *Service) ChangePassword(ctx context.Context, a *admin.AdminUser, current, next string, client ClientInfo) error {
	if a.UserID() == nil {
		return admin.ErrNotPlatformAdmin
	}
	if err := s.accounts.ChangePassword(ctx, *a.UserID(), current, next); err != nil {
		return err
	}
	if a.PasswordChangeRequired() {
		if err := s.admins.SetPasswordChangeRequired(ctx, a.ID(), false); err != nil {
			s.log.Warn("clear temporary-password marker", "error", err)
		}
	}
	if err := s.console.DeleteSessionsForAdmin(ctx, a.ID()); err != nil {
		s.log.Warn("end console sessions after password change", "error", err)
	}
	s.record(ctx, a, ActionPasswordChanged, client, "")
	return nil
}

// EndSessionsForAccount ends every console session of the administrator
// linked to the account userID, if there is one. The account's own sign-in
// calls it when the account's sessions are revoked for a credential change
// (password reset or change, two-step reset), so a console session cannot
// outlive the credentials it was opened with. Errors are logged: the
// credential change itself has already happened.
func (s *Service) EndSessionsForAccount(ctx context.Context, userID shared.ID) {
	a, err := s.admins.GetByUserID(ctx, userID)
	if err != nil {
		if !admin.IsAdminNotFound(err) {
			s.log.Warn("find administrator for revoked account sessions", "error", err)
		}
		return
	}
	if err := s.console.DeleteSessionsForAdmin(ctx, a.ID()); err != nil {
		s.log.Warn("end console sessions after account sessions were revoked", "error", err)
		return
	}
	s.recordNote(ctx, a, ActionSessionsEndedByAccount, ClientInfo{}, "the linked account's credentials changed")
}

// Logout ends the console session behind token. The console has its own
// sign-in, so no other session is touched. Unknown tokens are ignored.
func (s *Service) Logout(ctx context.Context, token string, client ClientInfo) error {
	if token == "" {
		return nil
	}
	sess, err := s.console.GetSessionByTokenHash(ctx, hashToken(token))
	if err != nil {
		if errors.Is(err, admin.ErrSessionNotFound) {
			return nil
		}
		return err
	}
	if err := s.console.DeleteSession(ctx, sess.ID); err != nil {
		return err
	}
	// A support session lives only as long as the console session that opened
	// it: signing out ends it now, with the audit rows and the owners' notice.
	if s.supportSessions != nil {
		s.supportSessions.EndForConsoleSession(ctx, sess.ID)
	}
	if a, err := s.admins.GetByID(ctx, sess.AdminID); err == nil {
		s.record(ctx, a, ActionLogout, client, "")
	}
	return nil
}

// ProvisionInput describes a new administrator.
type ProvisionInput struct {
	Email string
	Name  string
	Role  admin.AdminRole
	// BreakGlass makes a local emergency-access administrator (super_admin only).
	BreakGlass bool
	// ApprovalsActive says four-eyes approvals are in force (another super
	// admin approved this change). While they are, a super admin is invited by
	// e-mail only.
	ApprovalsActive bool
	// Reason is the provisioner's reason (trimmed, may be empty); the audit
	// row keeps it.
	Reason string
	// PlatformRole, when set, gives the new administrator a platform role in the same
	// request: they are stored together, or nobody is created.
	PlatformRole NewAdminRole
}

// NewAdminRole is the platform role a new administrator is created with.
type NewAdminRole interface {
	// Check runs before anything is written, with the administrator about to
	// be created; an error creates nobody.
	Check(ctx context.Context, a *admin.AdminUser) error
	// Create stores the administrator, links their sign-in account and gives
	// the role in one transaction.
	Create(ctx context.Context, a *admin.AdminUser, userID shared.ID) error
}

// Provision makes a new platform administrator by invitation (super admin
// action). The account has no password: a single-use set-password link is
// emailed to the new address, and the administrator then signs in on the
// console, sets up the second factor and is welcomed by a notice to the
// other administrators on the first sign-in. The link is returned to the
// caller only when the platform cannot send mail and the role may be handed
// it (see Provisioned.SetupLink); an email that already has an account is
// refused (admin.ErrEmailHasAccount).
func (s *Service) Provision(ctx context.Context, actor *admin.AdminUser, in ProvisionInput, client ClientInfo) (*Provisioned, error) {
	email, name, role := in.Email, in.Name, in.Role
	if in.BreakGlass && role != admin.AdminRoleSuperAdmin {
		return nil, shared.NewDomainError("VALIDATION", "a break-glass administrator must be a super admin", shared.ErrValidation)
	}
	canMail := s.CanSendInvitation(ctx)
	if !canMail && role == admin.AdminRoleSuperAdmin && in.ApprovalsActive {
		return nil, ErrInvitationNeedsEmail
	}
	if _, err := s.admins.GetByEmail(ctx, email); err == nil {
		return nil, admin.ErrAdminAlreadyExists
	}
	var creatorID *shared.ID
	if actor != nil {
		id := actor.ID()
		creatorID = &id
	}
	a, err := admin.NewAdminUser(email, name, role, creatorID)
	if err != nil {
		return nil, err
	}
	if in.BreakGlass {
		if err := a.SetBreakGlass(true); err != nil {
			return nil, err
		}
	}
	if in.PlatformRole != nil {
		if err := in.PlatformRole.Check(ctx, a); err != nil {
			return nil, err
		}
	}
	userID, inv, err := s.accounts.CreateInvitedAccount(ctx, a.Email(), a.Name(), AdminInvitationTTL)
	if err != nil {
		return nil, fmt.Errorf("create sign-in account: %w", err)
	}
	if err := s.storeNewAdmin(ctx, a, userID, in.PlatformRole); err != nil {
		return nil, err
	}

	out := &Provisioned{Admin: a, ExpiresAt: inv.ExpiresAt}
	switch {
	case canMail:
		if err := s.invites.SendAdminInvitation(ctx, a.Email(), a.Name(), inv.Token, AdminInvitationTTL); err != nil {
			s.log.Error("administrator invitation email failed; no link is returned", "admin_id", a.ID().String())
			out.EmailFailed = true
		} else {
			out.Emailed = true
		}
	case s.invites != nil:
		out.SetupLink = s.invites.SetupURL(inv.Token, a.Email())
	}

	if s.audit != nil && actor != nil {
		meta := map[string]interface{}{
			"invitation_emailed":  out.Emailed,
			"setup_link_returned": out.SetupLink != "",
		}
		b := admin.NewAuditLogBuilder(actor, ActionAdminProvisioned).
			Resource("admin_user", ptr(a.ID()), a.Email()).
			Context(client.IP, client.UserAgent)
		if out.SetupLink != "" {
			// The link reached the provisioner: a critical row of its own.
			disc := admin.NewAuditLogBuilder(actor, ActionInvitationLinkDisclosed).
				Resource("admin_user", ptr(a.ID()), a.Email()).
				Context(client.IP, client.UserAgent).Critical().Build()
			if err := s.audit.Create(ctx, disc); err != nil {
				s.log.Warn("audit invitation link disclosure", "error", err)
			}
		}
		if a.IsBreakGlass() {
			meta["break_glass"] = true
			b = b.High()
		}
		addReason(meta, in.Reason)
		entry := b.Request("", "", meta).Build()
		if err := s.audit.Create(ctx, entry); err != nil {
			s.log.Warn("audit admin provisioning", "error", err)
		}
	}
	summary := fmt.Sprintf("added %s as %s", a.Email(), roleLabel(a.Role()))
	if a.IsBreakGlass() {
		summary += " (break-glass)"
	}
	s.NotifyRosterChange(ctx, actor, RosterAdminAdded, summary, client)
	return out, nil
}

// storeNewAdmin writes the administrator and the link to their sign-in
// account, with their platform role when one was asked for.
func (s *Service) storeNewAdmin(ctx context.Context, a *admin.AdminUser, userID shared.ID, role NewAdminRole) error {
	if role != nil {
		return role.Create(ctx, a, userID)
	}
	if err := s.admins.Create(ctx, a); err != nil {
		return err
	}
	if err := s.admins.LinkUser(ctx, a.ID(), userID); err != nil {
		// Compensate: do not leave an unlinked administrator behind.
		if derr := s.admins.Delete(ctx, a.ID()); derr != nil {
			s.log.Error("remove unlinked administrator", "error", derr)
		}
		return err
	}
	return nil
}

// ResetCredentials removes another administrator's second factor and ends
// their console sessions (for a lost authenticator); they enroll a new one the
// next time they open the console. Their password is their user account's and
// is reset through the normal forgot-password flow. actor is the super admin;
// reason (may be empty) is kept in the audit row.
func (s *Service) ResetCredentials(ctx context.Context, actor *admin.AdminUser, targetID shared.ID, reason string, client ClientInfo) error {
	target, err := s.admins.GetByID(ctx, targetID)
	if err != nil {
		return err
	}
	if err := s.console.DeleteSessionsForAdmin(ctx, target.ID()); err != nil {
		return err
	}
	if err := s.console.DeleteCredentials(ctx, target.ID()); err != nil {
		return err
	}
	s.forgetFactors(target)
	if s.factors != nil {
		if err := s.factors.DeleteFactorsForAdmin(ctx, target.ID()); err != nil {
			return err
		}
	}
	if s.audit != nil {
		entry := admin.NewAuditLogBuilder(actor, ActionCredentialsReset).
			Resource("admin_user", ptr(target.ID()), target.Email()).
			Context(client.IP, client.UserAgent).
			Request("", "", addReason(nil, reason)).
			Build()
		if err := s.audit.Create(ctx, entry); err != nil {
			s.log.Warn("audit console credentials reset", "error", err)
		}
	}
	s.NotifyRosterChange(ctx, actor, RosterCredentialsReset,
		fmt.Sprintf("reset the console sign-in of %s (they enroll a new second factor)", target.Email()), client)
	return nil
}

func (s *Service) newSession(ctx context.Context, adminID shared.ID, verified bool, ttl time.Duration, authMethod string, client ClientInfo) (string, error) {
	return s.createSession(ctx, &admin.Session{AdminID: adminID, MFAVerified: verified, AuthMethod: authMethod}, ttl, client)
}

// createSession stores sess (AdminID, MFAVerified, AuthMethod and any pending
// IdP binding set by the caller) with a fresh token and returns the token.
func (s *Service) createSession(ctx context.Context, sess *admin.Session, ttl time.Duration, client ClientInfo) (string, error) {
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	now := s.now()
	sess.ID = shared.NewID()
	sess.TokenHash = hash
	sess.CreatedAt = now
	sess.ExpiresAt = now.Add(ttl)
	sess.LastSeenAt = now
	sess.IP = client.IP
	sess.UserAgent = truncate(client.UserAgent, 512)
	err = s.console.CreateSession(ctx, sess)
	if err != nil {
		return "", err
	}
	return token, nil
}

// recordFailure counts a failed factor toward lockout and audits it.
func (s *Service) recordFailure(ctx context.Context, a *admin.AdminUser, client ClientInfo, action, reason string) {
	// Counted in the database, never written back from the copy this request
	// read: concurrent failures each count, and a role or active-state change
	// made meanwhile is kept.
	a.RecordFailedLogin(client.IP)
	lockedUntil, err := s.admins.RecordFailedLogin(ctx, a.ID(), client.IP, s.now())
	if err != nil {
		s.log.Warn("record admin failed login", "error", err)
	}
	if a.IsLocked() || (lockedUntil != nil && s.now().Before(*lockedUntil)) {
		// A locked account keeps no live sessions.
		if err := s.console.DeleteSessionsForAdmin(ctx, a.ID()); err != nil {
			s.log.Warn("end sessions of locked admin", "error", err)
		}
	}
	s.record(ctx, a, action, client, reason)
}

func (s *Service) record(ctx context.Context, a *admin.AdminUser, action string, client ClientInfo, reason string) {
	if s.audit == nil {
		return
	}
	b := admin.NewAuditLogBuilder(a, action).Context(client.IP, client.UserAgent)
	if reason != "" {
		b = b.Error(reason)
	}
	s.writeAudit(ctx, action, b.Build())
}

// recordNote audits a successful event with an optional note (e.g. how the
// second factor was satisfied).
func (s *Service) recordNote(ctx context.Context, a *admin.AdminUser, action string, client ClientInfo, note string) {
	if s.audit == nil {
		return
	}
	b := admin.NewAuditLogBuilder(a, action).Context(client.IP, client.UserAgent)
	if note != "" {
		b = b.Request("", "", map[string]interface{}{"note": note})
	}
	s.writeAudit(ctx, action, b.Build())
}

func (s *Service) writeAudit(ctx context.Context, action string, entry *admin.AuditLog) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Create(ctx, entry); err != nil {
		s.log.Warn("audit admin console event", "action", action, "error", err)
	}
}

func ptr[T any](v T) *T { return &v }

// addReason adds an administrator's reason for an action to an audit body
// (creating the body when needed). An empty reason leaves the body as it is.
func addReason(body map[string]interface{}, reason string) map[string]interface{} {
	if reason = strings.TrimSpace(reason); reason == "" {
		return body
	}
	if body == nil {
		body = map[string]interface{}{}
	}
	body["reason"] = reason
	return body
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
