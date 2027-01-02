package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/pkg/apierror"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// EntryRefusal is the answer of CheckEntry when an organization's entry
// requirements are not met. The HTTP layer renders Status, Code and Message.
type EntryRefusal struct {
	Status  int
	Code    apierror.Code
	Message string
	cause   error
}

func (e *EntryRefusal) Error() string { return e.Message }
func (e *EntryRefusal) Unwrap() error { return e.cause }

// HTTPStatus, ErrorCode and PublicMessage let the middleware render the
// refusal without importing this package.
func (e *EntryRefusal) HTTPStatus() int       { return e.Status }
func (e *EntryRefusal) ErrorCode() string     { return string(e.Code) }
func (e *EntryRefusal) PublicMessage() string { return e.Message }

// CheckEntry re-applies, for the organization tenantID, the requirements that
// token issuance applies: the verified-email rule, SSO enforcement, the
// identity provider binding (another organization's IdP does not stand in for
// the account's own sign-in), the organization's two-factor rule, its
// personal-account policy and the outside-member privilege rule.
// It runs on every request of a route that names the organization in the URL
// (/api/v1/tenants/{tenant}/...): such a route accepts a token minted for
// another organization, and the requirements of the organization in the URL
// must hold there too. The session is the token's own session, so a social or
// other federated sign-in is judged exactly as it would be at token issuance.
// A refusal is an *EntryRefusal; any other error is a failure to decide and
// the caller must refuse the request.
// The organization's audit log gets both outcomes, once for each session.
func (s *AuthService) CheckEntry(ctx context.Context, sessionID, userID, tenantID string) error {
	sess, u, err := s.checkEntry(ctx, sessionID, userID, tenantID, func(sess *sessiondom.Session, u *userdom.User, refusal *EntryRefusal) error {
		s.recordEntryRefused(ctx, sess, u, tenantID, refusal)
		return refusal
	})
	if err != nil {
		return err
	}
	s.recordEntered(ctx, sess, u, tenantID)
	return nil
}

// CheckEntryToStopDeletion is CheckEntry for an owner who stops their
// organization's scheduled deletion. The organization is closed to everyone
// while it waits, so a rule that only its settings or its identity provider
// could satisfy can no longer be repaired, and refusing the owner would lose
// the organization. Such a rule is passed over when the owner has just signed
// in (StepUpWindow); the codes of the rules passed over are returned for the
// audit entry. A rule the owner can still meet from the sign-in page (a
// verified email, a second factor, their own sign-in) holds as everywhere.
func (s *AuthService) CheckEntryToStopDeletion(ctx context.Context, sessionID, userID, tenantID string) ([]string, error) {
	var passed []string
	_, _, err := s.checkEntry(ctx, sessionID, userID, tenantID, func(sess *sessiondom.Session, u *userdom.User, refusal *EntryRefusal) error {
		if !beyondReachWhileClosed(sess, u, refusal) {
			return refusal
		}
		at, err := s.RecentAuthAt(ctx, userID, sessionID, tenantID)
		if err != nil && !errors.Is(err, ErrStepUpUnavailable) {
			return fmt.Errorf("read the session's last sign-in: %w", err)
		}
		if err != nil || time.Since(at) > StepUpWindow {
			return &EntryRefusal{Status: http.StatusForbidden, Code: apierror.CodeReauthRequired,
				Message: "Sign in again, then stop the deletion within 10 minutes.", cause: refusal}
		}
		passed = append(passed, string(refusal.Code))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return passed, nil
}

// beyondReachWhileClosed says whether a refused rule cannot be met from the
// sign-in page while the organization is closed.
func beyondReachWhileClosed(sess *sessiondom.Session, u *userdom.User, refusal *EntryRefusal) bool {
	switch {
	case errors.Is(refusal, ErrSSORequired), errors.Is(refusal, ErrSSOMFAEvidenceRequired), errors.Is(refusal, ErrPersonalAccountsBlocked):
		return true
	case errors.Is(refusal, ErrMFAEnrollmentRequired):
		// A session of an organization's identity provider cannot set up our
		// second factor (SessionMFAChallenge); a password or social one can.
		return sess.AuthMethod().IsFederated() && (!sess.IDPTenantID().IsZero() || !isSocialAccount(u))
	default:
		return false
	}
}

// checkEntry applies the rules in order and returns the session and account
// they let in. onRefusal decides what a refused rule means: nil goes on to
// the next rule.
func (s *AuthService) checkEntry(ctx context.Context, sessionID, userID, tenantID string,
	onRefusal func(*sessiondom.Session, *userdom.User, *EntryRefusal) error) (*sessiondom.Session, *userdom.User, error) {
	sid, err := shared.IDFromString(sessionID)
	if err != nil {
		return nil, nil, &EntryRefusal{Status: http.StatusUnauthorized, Code: apierror.CodeUnauthorized,
			Message: "Your session is no longer valid. Sign in again.", cause: sessiondom.ErrSessionNotFound}
	}
	uid, err := shared.IDFromString(userID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid user id", shared.ErrValidation)
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	sess, err := s.sessionRepo.GetByID(ctx, sid)
	if err != nil {
		if errors.Is(err, sessiondom.ErrSessionNotFound) || shared.IsNotFound(err) {
			return nil, nil, &EntryRefusal{Status: http.StatusUnauthorized, Code: apierror.CodeUnauthorized,
				Message: "Your session is no longer valid. Sign in again.", cause: err}
		}
		return nil, nil, fmt.Errorf("failed to load session: %w", err)
	}
	if !sess.IsActive() || sess.UserID() != uid {
		return nil, nil, &EntryRefusal{Status: http.StatusUnauthorized, Code: apierror.CodeUnauthorized,
			Message: "Your session is no longer valid. Sign in again.", cause: sessiondom.ErrSessionExpired}
	}
	m, err := s.tenantRepo.GetMembership(ctx, uid, tid)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load membership: %w", err)
	}

	u, err := s.userRepo.GetByID(ctx, uid)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load user: %w", err)
	}

	for _, check := range []func() error{
		func() error { return s.enforceEmailVerificationPolicy(ctx, u, tenantID) },
		func() error { return s.enforceSSOPolicy(ctx, sess, tenantID, m.Role().String(), admitCheck) },
		func() error { return s.enforceIdPBindingPolicy(ctx, sess, uid, tenantID) },
		func() error { return s.enforceMFAPolicy(ctx, sess, uid, tenantID) },
		func() error { return s.enforcePersonalPolicy(ctx, sess, uid, tenantID) },
		func() error { return s.enforceOutsidePrivilegePolicy(ctx, sess, uid, tenantID) },
	} {
		err := check()
		if err == nil {
			continue
		}
		err = EntryRefusalFor(err)
		var refusal *EntryRefusal
		if errors.As(err, &refusal) {
			err = onRefusal(sess, u, refusal)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return sess, u, nil
}

// Codes of entry refusals that token issuance answers with the same code
// (the handler's auth error table): the console turns each into its one next
// step, so a refusal per request must say exactly what the token request said.
const (
	CodeSSORequired            apierror.Code = "SSO_REQUIRED"
	CodeMFAIDPEvidenceRequired apierror.Code = "MFA_IDP_EVIDENCE_REQUIRED"
)

// EntryRefusalFor maps a requirement failure to its refusal; anything that is
// not a known requirement is returned unchanged (a failure to decide). Each
// code is the one token issuance answers for the same requirement.
func EntryRefusalFor(err error) error {
	switch {
	case errors.Is(err, ErrSSORequired):
		return &EntryRefusal{Status: http.StatusForbidden, Code: CodeSSORequired,
			Message: "This organization requires SSO sign-in. Please sign in through your identity provider.", cause: err}
	case errors.Is(err, ErrSSOMFAEvidenceRequired):
		return &EntryRefusal{Status: http.StatusForbidden, Code: CodeMFAIDPEvidenceRequired,
			Message: "This organization requires your identity provider to confirm a second factor. Sign in again through your identity provider with multi-factor authentication.", cause: err}
	case errors.Is(err, ErrMFAEnrollmentRequired):
		return &EntryRefusal{Status: http.StatusForbidden, Code: apierror.CodeMFAEnrollmentRequired,
			Message: "This organization requires two-factor authentication. Set it up to continue.", cause: err}
	case errors.Is(err, ErrEmailNotVerified):
		return &EntryRefusal{Status: http.StatusForbidden, Code: "EMAIL_NOT_VERIFIED",
			Message: "This organization requires a verified email address. Verify your email and sign in again.", cause: err}
	case errors.Is(err, ErrOwnSignInRequired):
		return &EntryRefusal{Status: http.StatusForbidden, Code: CodeOwnSignInRequired,
			Message: "Your session comes from another organization's identity provider. Sign in with your own account to open this organization.", cause: err}
	case errors.Is(err, ErrPersonalAccountsBlocked):
		return &EntryRefusal{Status: http.StatusForbidden, Code: "PERSONAL_ACCOUNTS_BLOCKED",
			Message: "This organization does not accept personal email accounts.", cause: err}
	}
	return err
}
