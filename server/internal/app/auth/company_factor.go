package auth

// An owner who signs in only through the company's identity provider has no
// password to prove a two-factor setup with. A code sent to the account's own
// address, or one handed over from the console, takes its place, and the
// authenticator set up that way counts only in the organizations listed for
// it: what the company's provider vouched for opens nothing else.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/totp"
)

var (
	// ErrSetupCodeInvalid: the emailed or setup code was wrong, expired,
	// used, replaced, or not this session's.
	ErrSetupCodeInvalid = errors.New("the code is wrong or no longer valid")
	// ErrSetupCodeNeeded: no code can be sent by mail; a platform
	// administrator has to issue one.
	ErrSetupCodeNeeded = errors.New("a setup code from a platform administrator is needed")
	// ErrFactorCountsElsewhere: an act on the account itself asked with an
	// authenticator that does not count in every organization of the person.
	ErrFactorCountsElsewhere = errors.New("your authenticator does not count for all your organizations")
)

// Why a code cannot be sent by mail.
const (
	SetupReasonNoMail            = "no_mail"
	SetupReasonAddress           = "address"
	SetupReasonOtherOrganization = "other_organization"
	SetupReasonNotConfirmed      = "not_confirmed"
)

// SetupCodeNeededError is ErrSetupCodeNeeded with the reason.
type SetupCodeNeededError struct{ Reason string }

func (e *SetupCodeNeededError) Error() string { return ErrSetupCodeNeeded.Error() }

// Unwrap lets errors.Is match ErrSetupCodeNeeded.
func (e *SetupCodeNeededError) Unwrap() error { return ErrSetupCodeNeeded }

// SetupProof is what stands for the password at a company account's setup:
// exactly one of the two.
type SetupProof struct {
	EmailCode string
	SetupCode string
}

// IdentityLister lists the sign-ins of an account.
type IdentityLister interface {
	ListByUser(ctx context.Context, userID shared.ID) ([]*useridentity.Identity, error)
}

// SetupCodeMailer mails the code to the account's own address.
type SetupCodeMailer interface {
	CanDeliverTo(ctx context.Context, tenantID string) bool
	SendSetupCodeEmail(ctx context.Context, email, name, organization, code string) error
	// SendSetupCodeIssuedEmail tells an owner that the console issued a code
	// for account. It never carries the code.
	SendSetupCodeIssuedEmail(ctx context.Context, email, account, organization string) error
}

// companySetupVia names the path in the audit trail.
const companySetupVia = "company_sign_in"

// companyRecentSignIn is how recent the sign-in at the company provider must
// be to ask for a code.
const companyRecentSignIn = 10 * time.Minute

const proofCodeKeyLabel = "openctem/proof-code/v1"

// SetIdentityStore tells which accounts have no sign-in of their own.
func (s *AuthService) SetIdentityStore(ids IdentityLister) { s.identities = ids }

// SetSetupCodeMailer wires the mail that carries the code.
func (s *AuthService) SetSetupCodeMailer(m SetupCodeMailer) { s.setupMailer = m }

// SetCompanySetupNotices tells the other owners when an authenticator was set
// up through the company's sign-in.
func (s *AuthService) SetCompanySetupNotices(inApp SSOChangeInAppNotifier, owners SAMLCertOwners) {
	s.ownerNotices, s.ownerLister = inApp, owners
}

// companySignIn is a signed-in owner of an organization whose account has no
// sign-in but that organization's identity provider.
type companySignIn struct {
	user   *userdom.User
	sess   *sessiondom.Session
	tenant shared.ID
}

// isCompanyAccount reports an account with no password and no sign-in of its
// own. Unknown is no.
func (s *AuthService) isCompanyAccount(ctx context.Context, u *userdom.User) (bool, error) {
	if u.PasswordHash() != nil || s.identities == nil {
		return false, nil
	}
	ids, err := s.identities.ListByUser(ctx, u.ID())
	if err != nil {
		return false, fmt.Errorf("list sign-ins: %w", err)
	}
	if len(ids) == 0 {
		return false, nil
	}
	return !slices.ContainsFunc(ids, func(i *useridentity.Identity) bool { return !i.ManagedBySSO() }), nil
}

// isActiveOwner reports an active owner membership. Unknown is an error.
func (s *AuthService) isActiveOwner(ctx context.Context, userID, tenantID shared.ID) (bool, error) {
	if s.tenantRepo == nil {
		return false, nil
	}
	m, err := s.tenantRepo.GetMembership(ctx, userID, tenantID)
	if err != nil {
		if shared.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("load membership: %w", err)
	}
	return m.IsActive() && m.IsOwner(), nil
}

// companyOwner answers who is asking, or ErrMFANotSupported for everybody
// this path is not for. It reads only the signed-in account.
func (s *AuthService) companyOwner(ctx context.Context, userID, sessionID string) (*companySignIn, error) {
	if !s.mfaEnabled() || s.companyFactors == nil || s.sessionRepo == nil {
		return nil, ErrMFAUnavailable
	}
	u, err := s.mfaUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if err := s.ownLocked(ctx, u.ID()); err != nil {
		return nil, err
	}
	if !u.IsActive() {
		return nil, ErrAccountSuspended
	}
	company, err := s.isCompanyAccount(ctx, u)
	if err != nil {
		return nil, err
	}
	sid, perr := shared.IDFromString(sessionID)
	if !company || perr != nil {
		return nil, ErrMFANotSupported
	}
	sess, err := s.sessionRepo.GetByID(ctx, sid)
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}
	if sess.UserID() != u.ID() || !sess.IsActive() || !sess.AuthMethod().IsFederated() || sess.IDPTenantID().IsZero() {
		return nil, ErrMFANotSupported
	}
	owner, err := s.isActiveOwner(ctx, u.ID(), sess.IDPTenantID())
	if err != nil {
		return nil, err
	}
	if !owner {
		return nil, ErrMFANotSupported
	}
	return &companySignIn{user: u, sess: sess, tenant: sess.IDPTenantID()}, nil
}

// signedInRecently returns nil when the provider stated a recent
// authentication, or the provider is Google, which states none, and the sign-in
// itself is new. A new sign-in without a stated authentication is
// not_confirmed: signing in again would not help.
func (s *AuthService) signedInRecently(ctx context.Context, c *companySignIn) error {
	fresh := time.Since(c.sess.CreatedAt()) <= companyRecentSignIn
	if fresh && canonicalIssuer(c.sess.IDPIssuer()) == googleIssuer {
		return nil
	}
	at, err := s.RecentAuthAt(ctx, c.user.ID().String(), c.sess.ID().String(), c.tenant.String())
	switch {
	case err != nil:
		return ErrReauthRequired
	case time.Since(at) <= companyRecentSignIn:
		return nil
	case fresh && at.Unix() <= 0:
		if store, ok := s.sessionRepo.(providerAuthStore); ok {
			stated, serr := store.ProviderAuthStated(ctx, c.sess.ID(), c.user.ID())
			if serr != nil {
				return fmt.Errorf("read the provider authentication: %w", serr)
			}
			if stated {
				return ErrReauthRequired
			}
		}
		return &SetupCodeNeededError{Reason: SetupReasonNotConfirmed}
	}
	return ErrReauthRequired
}

// ownsAnOrganization reports whether a company account, signed in through an
// organization's connection in this session, is an active owner somewhere. It
// reads only the signed-in account.
func (s *AuthService) ownsAnOrganization(ctx context.Context, userID, sessionID string) (bool, error) {
	u, company, err := s.companyUser(ctx, userID)
	if err != nil || !company || s.tenantRepo == nil || s.sessionRepo == nil {
		return false, err
	}
	sid, perr := shared.IDFromString(sessionID)
	if perr != nil {
		return false, nil //nolint:nilerr // no session: nothing is told
	}
	sess, err := s.sessionRepo.GetByID(ctx, sid)
	if err != nil {
		return false, fmt.Errorf("failed to get session: %w", err)
	}
	if sess.UserID() != u.ID() || !sess.IsActive() || !sess.AuthMethod().IsFederated() || sess.IDPTenantID().IsZero() {
		return false, nil
	}
	memberships, err := s.tenantRepo.GetUserMemberships(ctx, u.ID())
	if err != nil {
		return false, fmt.Errorf("load memberships: %w", err)
	}
	return slices.ContainsFunc(memberships, func(m tenantdom.UserMembership) bool {
		return m.Role == string(tenantdom.RoleOwner)
	}), nil
}

func (s *AuthService) proofCodeHash(userID, tenantID shared.ID, kind, code string) string {
	key := hmac.New(sha256.New, []byte(s.config.JWTSecret))
	key.Write([]byte(proofCodeKeyLabel))
	h := hmac.New(sha256.New, key.Sum(nil))
	fmt.Fprintf(h, "%s|%s|%s|%s", userID.String(), tenantID.String(), kind, code)
	return hex.EncodeToString(h.Sum(nil))
}

// newProofCode returns a random code of totp.Digits digits.
func newProofCode() (string, error) {
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(totp.Digits)), nil)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return "", fmt.Errorf("generate code: %w", err)
	}
	return fmt.Sprintf("%0*d", totp.Digits, n), nil
}

func (s *AuthService) createProofCode(ctx context.Context, c *mfa.ProofCode, ttl time.Duration) (string, error) {
	code, err := newProofCode()
	if err != nil {
		return "", err
	}
	c.ID = shared.NewID()
	c.CodeHash = s.proofCodeHash(c.UserID, c.TenantID, c.Kind, code)
	c.ExpiresAt = time.Now().UTC().Add(ttl)
	if err := s.companyFactors.CreateProofCode(ctx, c); err != nil {
		return "", err
	}
	return code, nil
}

// RequestSetupEmailCode mails a code to the account's own address.
func (s *AuthService) RequestSetupEmailCode(ctx context.Context, actx auditapp.AuditContext, userID, sessionID string) (time.Time, error) {
	c, err := s.companyOwner(ctx, userID, sessionID)
	if errors.Is(err, ErrMFANotSupported) {
		// An owner signed in through another organization's connection is
		// told so; everybody else learns nothing.
		owns, oerr := s.ownsAnOrganization(ctx, userID, sessionID)
		if oerr != nil {
			return time.Time{}, oerr
		}
		if owns {
			return time.Time{}, &SetupCodeNeededError{Reason: SetupReasonOtherOrganization}
		}
	}
	if err != nil {
		return time.Time{}, err
	}
	if reason := s.mailRefused(ctx, c); reason != "" {
		return time.Time{}, &SetupCodeNeededError{Reason: reason}
	}
	// Asked last: nobody signs in again only to learn that no mail can be sent.
	if err := s.signedInRecently(ctx, c); err != nil {
		return time.Time{}, err
	}
	pc := &mfa.ProofCode{UserID: c.user.ID(), TenantID: c.tenant, SessionID: c.sess.ID(), Kind: mfa.ProofMail}
	actx.TenantID = c.tenant.String()
	code, err := s.createProofCode(ctx, pc, mfa.ProofMailTTL)
	if err != nil {
		if errors.Is(err, mfa.ErrProofCodeLimit) {
			s.auditCodeRequest(ctx, actx, c.user, err)
		}
		return time.Time{}, err
	}
	org := ""
	if t, terr := s.tenantRepo.GetByID(ctx, c.tenant); terr == nil && t != nil {
		org = t.Name()
	}
	if err := s.setupMailer.SendSetupCodeEmail(ctx, c.user.Email(), c.user.Name(), org, code); err != nil {
		s.logger.Error("failed to send the setup code", "user_id", userID, "error", logger.SanitizeError(err))
		// A caller that gave up must not leave the code open or the failure
		// unrecorded. It still counts for the day.
		done := context.WithoutCancel(ctx)
		if derr := s.companyFactors.MarkProofCodeUndelivered(done, c.user.ID(), c.tenant, pc.ID); derr != nil {
			s.logger.Error("failed to close an unsent setup code", "user_id", userID, "error", logger.SanitizeError(derr))
		}
		s.auditCodeRequest(done, actx, c.user, errors.New("the mail could not be sent"))
		return time.Time{}, &SetupCodeNeededError{Reason: SetupReasonNoMail}
	}
	s.auditCodeRequest(context.WithoutCancel(ctx), actx, c.user, nil)
	return pc.ExpiresAt, nil
}

// mailRefused is why no code can be mailed to this account, or "".
func (s *AuthService) mailRefused(ctx context.Context, c *companySignIn) string {
	if s.setupMailer == nil || !s.setupMailer.CanDeliverTo(ctx, c.tenant.String()) {
		return SetupReasonNoMail
	}
	// A mailbox on a domain whose verified owner lost it proves nothing.
	if s.lapsedDomains != nil {
		email := c.user.Email()
		lapsed, err := s.lapsedDomains.IsLapsedSSODomain(ctx, email[strings.LastIndex(email, "@")+1:])
		if err != nil || lapsed {
			return SetupReasonAddress
		}
	}
	return ""
}

// auditCodeRequest records that a code was asked for, never the code.
func (s *AuthService) auditCodeRequest(ctx context.Context, actx auditapp.AuditContext, u *userdom.User, failure error) {
	id := u.ID().String()
	event := auditapp.NewSuccessEvent(auditdom.ActionAuthSetupCodeRequested, auditdom.ResourceTypeUser, id)
	message := "A two-factor setup code was mailed"
	if failure != nil {
		event = auditapp.NewFailureEvent(auditdom.ActionAuthSetupCodeRequested, auditdom.ResourceTypeUser, id, failure)
		message = "A two-factor setup code was not sent"
	}
	s.audit(ctx, actx, event.WithResourceName(u.Email()).WithMessage(message))
}

// provenFor returns the kind of the code this session used for this
// organization while a setup lasts, or "".
func (s *AuthService) provenFor(ctx context.Context, c *companySignIn) (string, error) {
	return s.companyFactors.UsedProofKind(ctx, c.user.ID(), c.tenant, c.sess.ID(), time.Now().Add(-MFASetupTokenTTL))
}

// useProof spends the code given. A wrong one counts towards the pause of the
// person's own checks.
func (s *AuthService) useProof(ctx context.Context, actx auditapp.AuditContext, c *companySignIn, proof SetupProof) error {
	kind, code := mfa.ProofMail, normalizeTOTPCode(proof.EmailCode)
	if setup := normalizeTOTPCode(proof.SetupCode); setup != "" {
		if code != "" {
			return ErrSetupCodeInvalid
		}
		kind, code = mfa.ProofPlatform, setup
	}
	if code == "" {
		return ErrSetupCodeInvalid
	}
	ok, err := s.ownCheck(ctx, c.user.ID(), ownSetupCode, func() (bool, error) {
		return s.companyFactors.ConsumeProofCode(ctx, mfa.ProofAttempt{
			UserID: c.user.ID(), TenantID: c.tenant, SessionID: c.sess.ID(), Kind: kind,
			CodeHash: s.proofCodeHash(c.user.ID(), c.tenant, kind, code),
		})
	})
	if err != nil {
		return err
	}
	if !ok {
		s.auditAccountCodeFailure(ctx, actx, c.user, "setup_proof")
		return ErrSetupCodeInvalid
	}
	return nil
}

// factorOf returns the account's factor, nil when it has none.
func (s *AuthService) factorOf(ctx context.Context, userID shared.ID) (*mfa.Factor, error) {
	f, err := s.mfaRepo.GetFactor(ctx, userID)
	if errors.Is(err, mfa.ErrFactorNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load mfa factor: %w", err)
	}
	return f, nil
}

// BeginMFASetupWithProof is BeginMFASetup for a company account. Over an
// authenticator that counts in other organizations it shows no secret and
// answers Existing, only after the proof was accepted.
func (s *AuthService) BeginMFASetupWithProof(ctx context.Context, actx auditapp.AuditContext, userID, sessionID string, proof SetupProof, setupToken string) (*MFASetup, error) {
	c, err := s.companyOwner(ctx, userID, sessionID)
	if err != nil {
		return nil, err
	}
	f, err := s.factorOf(ctx, c.user.ID())
	if err != nil {
		return nil, err
	}
	// A browser that was shown the secret starts again without a new code.
	renewing := false
	if _, shown := s.pendingSecretShownTo(f, setupToken); shown {
		kind, err := s.provenFor(ctx, c)
		if err != nil {
			return nil, err
		}
		renewing = kind != ""
	}
	if !renewing {
		if err := s.useProof(ctx, actx, c, proof); err != nil {
			return nil, err
		}
	}
	if f != nil && f.Enabled {
		if f.CountsIn(c.tenant) {
			return nil, ErrMFAAlreadyEnabled
		}
		return &MFASetup{Existing: true}, nil
	}
	return s.beginSetup(ctx, c.user, f, setupToken)
}

// EnableMFAWithProof is EnableMFA for a company account. The authenticator
// counts only in the organization of the session; an existing one is added to
// it with one of its codes, and no recovery codes are issued. activated: the
// authenticator now counts in this organization; it is true also for an
// existing one, which has no recovery codes to return.
func (s *AuthService) EnableMFAWithProof(ctx context.Context, actx auditapp.AuditContext, userID, sessionID string, proof SetupProof, setupToken, code string) (codes []string, activated bool, err error) {
	c, err := s.companyOwner(ctx, userID, sessionID)
	if err != nil {
		return nil, false, err
	}
	kind, err := s.provenFor(ctx, c)
	if err != nil {
		return nil, false, err
	}
	if kind == "" {
		if err := s.useProof(ctx, actx, c, proof); err != nil {
			return nil, false, err
		}
		if kind, err = s.provenFor(ctx, c); err != nil || kind == "" {
			return nil, false, errors.Join(ErrSetupCodeInvalid, err)
		}
	}
	f, err := s.factorOf(ctx, c.user.ID())
	if err != nil {
		return nil, false, err
	}
	if f != nil && f.Enabled {
		if f.CountsIn(c.tenant) {
			return nil, false, ErrMFAAlreadyEnabled
		}
		out, err := s.verifyTOTP(ctx, f, code)
		if err != nil {
			return nil, false, err
		}
		// A code already used is refused without counting as a wrong one.
		if out != totpReplayed {
			if err := s.ownTry(ctx, c.user.ID(), out == totpAccepted, userdom.FailedLoginWrongCode); err != nil {
				return nil, false, err
			}
		}
		if out == totpInvalid {
			s.auditAccountCodeFailure(ctx, actx, c.user, "add_organization")
		}
		if out != totpAccepted {
			return nil, false, ErrMFACodeInvalid
		}
		if err := s.companyFactors.AddFactorOrganization(ctx, c.user.ID(), c.tenant); err != nil {
			return nil, false, err
		}
	} else {
		codes, err = s.activateForOrganization(ctx, c, f, setupToken, code)
		if err != nil {
			return nil, false, err
		}
	}
	s.companySetupDone(ctx, actx, c, kind)
	return codes, true, nil
}

func (s *AuthService) activateForOrganization(ctx context.Context, c *companySignIn, f *mfa.Factor, setupToken, code string) ([]string, error) {
	secret, ok := s.pendingSecretShownTo(f, setupToken)
	if !ok {
		return nil, ErrMFANoPendingSetup
	}
	step, ok := totp.Verify(secret, normalizeTOTPCode(code), time.Now())
	if !ok {
		return nil, ErrMFACodeInvalid
	}
	codes, hashes, err := s.newRecoveryCodes()
	if err != nil {
		return nil, err
	}
	activated, err := s.companyFactors.ActivateForOrganization(ctx, c.user.ID(), c.tenant, f.PendingSecretEncrypted, step, hashes)
	if err != nil {
		return nil, err
	}
	if !activated {
		return nil, ErrMFANoPendingSetup
	}
	return codes, nil
}

// companySetupDone signs out the other sessions, records the setup and tells
// the person and the other owners.
func (s *AuthService) companySetupDone(ctx context.Context, actx auditapp.AuditContext, c *companySignIn, proofKind string) {
	// The change is stored: the record and the notices go out also when the
	// request that made it has ended.
	ctx = context.WithoutCancel(ctx)
	u := c.user
	s.revokeUserSessions(ctx, u.ID(), c.sess.ID())
	actx.TenantID = c.tenant.String()
	s.audit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionAuthMFAEnabled, auditdom.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage("Two-factor authentication set up from a company sign-in; other sessions signed out").
		WithMetadata("via", companySetupVia).
		WithMetadata("proof", proofKind).
		WithMetadata("other_sessions_ended", true))
	if s.securityNotifier != nil {
		s.securityNotifier.NotifyMFAEnabled(ctx, u.Email(), u.Name(), actx.ActorIP)
	}
	s.tellOtherOwners(ctx, c.tenant, u)
}

// otherOwners lists the active owners of tenantID except u.
func (s *AuthService) otherOwners(ctx context.Context, tenantID shared.ID, u *userdom.User) []ssochange.OwnerContact {
	if s.ownerLister == nil {
		return nil
	}
	owners, err := s.ownerLister.ListActiveOwners(ctx, tenantID)
	if err != nil {
		s.logger.Error("list owners for a two-factor notice", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return nil
	}
	return slices.DeleteFunc(slices.Clone(owners), func(o ssochange.OwnerContact) bool { return o.UserID == u.ID() })
}

func (s *AuthService) notifyOwner(ctx context.Context, tenantID, to shared.ID, p notificationdom.NotificationParams) {
	if s.ownerNotices == nil {
		return
	}
	p.TenantID = tenantID
	p.Audience = notificationdom.AudienceUser
	p.AudienceID = &to
	p.NotificationType = notificationdom.TypeSystemAlert
	p.ResourceType = "user"
	if err := s.ownerNotices.Notify(ctx, p); err != nil {
		s.logger.Error("notify owner about two-factor authentication", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
}

func (s *AuthService) tellOtherOwners(ctx context.Context, tenantID shared.ID, u *userdom.User) {
	for _, o := range s.otherOwners(ctx, tenantID, u) {
		s.notifyOwner(ctx, tenantID, o.UserID, notificationdom.NotificationParams{
			Title:    "An owner set up two-factor authentication",
			Body:     u.Email() + " set up an authenticator from the company sign-in. It counts in this organization only.",
			Message:  notificationdom.Msg("mfa.company_setup", "email", u.Email()),
			Severity: notificationdom.SeverityMedium,
		})
	}
}

// tellSetupCodeIssued tells the owner the code is for, and the other owners,
// that the platform console issued one.
func (s *AuthService) tellSetupCodeIssued(ctx context.Context, tenantID shared.ID, u *userdom.User) {
	to := append(s.otherOwners(ctx, tenantID, u), ssochange.OwnerContact{UserID: u.ID(), Email: u.Email(), Name: u.Name()})
	mail := s.setupMailer != nil && s.setupMailer.CanDeliverTo(ctx, tenantID.String())
	org := ""
	if mail && s.tenantRepo != nil {
		if t, err := s.tenantRepo.GetByID(ctx, tenantID); err == nil && t != nil {
			org = t.Name()
		}
	}
	for _, o := range to {
		s.notifyOwner(ctx, tenantID, o.UserID, notificationdom.NotificationParams{
			Title:    "A two-factor setup code was issued",
			Body:     "A platform administrator issued a two-factor setup code for " + u.Email() + ".",
			Message:  notificationdom.Msg("mfa.setup_code_issued", "email", u.Email()),
			Severity: notificationdom.SeverityHigh,
		})
		if !mail || o.Email == "" {
			continue
		}
		if err := s.setupMailer.SendSetupCodeIssuedEmail(ctx, o.Email, u.Email(), org); err != nil {
			s.logger.Error("mail owner about a setup code", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
}

// companyReplacement is what both replacement steps need: the company owner,
// their active authenticator, and that it counts wherever they belong.
func (s *AuthService) companyReplacement(ctx context.Context, userID, sessionID string) (*companySignIn, *mfa.Factor, error) {
	c, err := s.companyOwner(ctx, userID, sessionID)
	if err != nil {
		return nil, nil, err
	}
	f, err := s.factorOf(ctx, c.user.ID())
	if err != nil {
		return nil, nil, err
	}
	if f == nil || !f.Enabled {
		return nil, nil, ErrMFANotEnabled
	}
	if err := s.accountActsAllowed(ctx, c.user.ID(), sessionID); err != nil {
		return nil, nil, err
	}
	return c, f, nil
}

// BeginMFAReplacementWithProof is BeginMFAReplacement for a company account:
// the proof code takes the password's place.
func (s *AuthService) BeginMFAReplacementWithProof(ctx context.Context, actx auditapp.AuditContext, userID, sessionID string, proof SetupProof, code, setupToken string) (*MFASetup, error) {
	c, f, err := s.companyReplacement(ctx, userID, sessionID)
	if err != nil {
		return nil, err
	}
	kind, err := s.provenFor(ctx, c)
	if err != nil {
		return nil, err
	}
	if kind == "" {
		if err := s.useProof(ctx, actx, c, proof); err != nil {
			return nil, err
		}
	}
	ok, err := s.ownCodeCheck(ctx, f, code)
	if err != nil {
		return nil, err
	}
	if !ok {
		s.auditAccountCodeFailure(ctx, actx, c.user, "replacement")
		return nil, ErrMFACodeInvalid
	}
	return s.beginSetup(ctx, c.user, f, setupToken)
}

// ConfirmMFAReplacementWithProof is ConfirmMFAReplacement for a company
// account. The new authenticator counts where the old one did.
func (s *AuthService) ConfirmMFAReplacementWithProof(ctx context.Context, actx auditapp.AuditContext, userID, sessionID, setupToken, code string) ([]string, error) {
	c, f, err := s.companyReplacement(ctx, userID, sessionID)
	if err != nil {
		return nil, err
	}
	kind, err := s.provenFor(ctx, c)
	if err != nil {
		return nil, err
	}
	secret, shown := s.pendingSecretShownTo(f, setupToken)
	if kind == "" || !shown {
		return nil, ErrMFANoPendingSetup
	}
	step, ok := totp.Verify(secret, normalizeTOTPCode(code), time.Now())
	if !ok {
		return nil, ErrMFACodeInvalid
	}
	codes, hashes, err := s.newRecoveryCodes()
	if err != nil {
		return nil, err
	}
	replace := s.mfaRepo.ReplaceActive
	if f.OrganizationOnly {
		replace = s.companyFactors.ReplaceActiveForOrganizations
	}
	replaced, err := replace(ctx, c.user.ID(), f.PendingSecretEncrypted, step, hashes)
	if err != nil {
		return nil, err
	}
	if !replaced {
		return nil, ErrMFANoPendingSetup
	}
	ctx = context.WithoutCancel(ctx)
	u := c.user
	s.revokeUserSessions(ctx, u.ID(), c.sess.ID())
	actx.TenantID = c.tenant.String()
	s.audit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionAuthMFAReplaced, auditdom.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage("Two-factor authenticator replaced; other sessions signed out").
		WithMetadata("via", companySetupVia).
		WithMetadata("other_sessions_ended", true))
	if s.securityNotifier != nil {
		s.securityNotifier.NotifyMFAReplaced(ctx, u.Email(), u.Name(), actx.ActorIP)
	}
	return codes, nil
}

// IssueSetupCode is the console's code for an owner whom no mail reaches. It
// is returned once.
func (s *AuthService) IssueSetupCode(ctx context.Context, actx auditapp.AuditContext, adminID, userID, tenantID shared.ID) (string, time.Time, error) {
	if !s.mfaEnabled() || s.companyFactors == nil {
		return "", time.Time{}, ErrMFAUnavailable
	}
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to get user: %w", err)
	}
	company, err := s.isCompanyAccount(ctx, u)
	if err != nil {
		return "", time.Time{}, err
	}
	owner, err := s.isActiveOwner(ctx, userID, tenantID)
	if err != nil {
		return "", time.Time{}, err
	}
	if !company || !owner || !u.IsActive() {
		return "", time.Time{}, ErrMFANotSupported
	}
	pc := &mfa.ProofCode{UserID: userID, TenantID: tenantID, Kind: mfa.ProofPlatform, IssuedBy: adminID}
	code, err := s.createProofCode(ctx, pc, mfa.ProofPlatformTTL)
	if err != nil {
		return "", time.Time{}, err
	}
	ctx = context.WithoutCancel(ctx)
	actx.TenantID = tenantID.String()
	s.audit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionPlatformUserSetupCodeIssued, auditdom.ResourceTypeUser, userID.String()).
		WithResourceName(u.Email()).
		WithMessage("A two-factor setup code was issued from the platform console").
		WithSeverity(auditdom.SeverityHigh))
	s.tellSetupCodeIssued(ctx, tenantID, u)
	return code, pc.ExpiresAt, nil
}

// ---------------------------------------------------------------------------
// Where an authenticator counts for the account itself
// ---------------------------------------------------------------------------

// factorForAccount reports whether f counts for acts on the account: an
// account-wide authenticator, or a limited one that covers every organization
// the person belongs to. limited: the session's second step was one that
// counted only in some organizations. Unknown is no.
func (s *AuthService) factorForAccount(ctx context.Context, f *mfa.Factor, limited bool) (bool, error) {
	if f == nil || !f.Enabled {
		return false, nil
	}
	if !f.OrganizationOnly && !limited {
		return true, nil
	}
	if s.tenantRepo == nil || len(f.Organizations) == 0 {
		return false, nil
	}
	// A suspended membership counts too: it can be restored.
	memberships, err := s.tenantRepo.GetUserMembershipsWithStatus(ctx, f.UserID)
	if err != nil {
		return false, fmt.Errorf("load memberships: %w", err)
	}
	for _, m := range slices.Concat(memberships.Active, memberships.Suspended) {
		tid, err := shared.IDFromString(m.TenantID)
		if err != nil || !slices.Contains(f.Organizations, tid) {
			return false, nil //nolint:nilerr // an unreadable membership is not covered
		}
	}
	return true, nil
}

// accountActsAllowed refuses an act on the account (changing the password,
// turning off the authenticator, linking a sign-in) that rests
// on an authenticator which does not count for all of the person's
// organizations. An account without one is not affected.
func (s *AuthService) accountActsAllowed(ctx context.Context, userID shared.ID, sessionID string) error {
	if !s.mfaEnabled() {
		return nil
	}
	f, err := s.factorOf(ctx, userID)
	if err != nil {
		return err
	}
	if f == nil || !f.Enabled {
		return nil
	}
	limited := false
	if sid, perr := shared.IDFromString(sessionID); perr == nil && s.sessionRepo != nil {
		sess, err := s.sessionRepo.GetByID(ctx, sid)
		if err != nil {
			return fmt.Errorf("failed to get session: %w", err)
		}
		limited = sess.SecondStepLimited()
	}
	if !f.OrganizationOnly && !limited {
		return nil
	}
	ok, err := s.factorForAccount(ctx, f, limited)
	if err != nil {
		return err
	}
	if !ok {
		return ErrFactorCountsElsewhere
	}
	return nil
}
