package auth

// The account's own second factor for a session that an organization's
// identity provider issued. docs/architecture/user-two-factor-authentication.md.
//
// A provider often says nothing about a second factor. A member the
// organization asks for one (a personal address, a privileged member from
// outside) then proves the account's own authenticator in place. The session
// that follows is still the provider's: it opens the same organizations, ends
// when the first one would, and the provider's logout finds it. The code is
// the person's proof, never the provider's (Session.MFAEvidence).

import (
	"context"
	"errors"
	"fmt"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// organizationSessionChallenge starts the step for a session issued by an
// organization's identity provider. It only verifies: setting up a factor
// from such a session would let the provider bind an authenticator to the
// account, so an account without one is told how to get it.
func (s *AuthService) organizationSessionChallenge(ctx context.Context, sess *sessiondom.Session, u *userdom.User, ip, ua string) (*MFAChallengeInfo, error) {
	enrolled, err := s.factorCounts(ctx, u.ID(), sess.IDPTenantID(), false)
	if err != nil {
		return nil, err
	}
	if !enrolled {
		if isPasswordAccount(u) {
			return nil, ErrMFAFederatedSession
		}
		return nil, ErrMFANoOwnSignIn
	}
	info, err := s.issueChallenge(ctx, &mfa.Challenge{
		UserID: u.ID(), Purpose: mfa.PurposeVerifySession, SessionID: sess.ID(), IPAddress: ip, UserAgent: ua,
	})
	if err != nil {
		return nil, err
	}
	info.Purpose = mfa.PurposeVerify // the same step for the person
	return info, nil
}

// continuedSession loads the session a challenge continues. It must still be
// the person's active session of an organization's provider.
func (s *AuthService) continuedSession(ctx context.Context, c *mfa.Challenge) (*sessiondom.Session, error) {
	sess, err := s.sessionRepo.GetByID(ctx, c.SessionID)
	if errors.Is(err, sessiondom.ErrSessionNotFound) {
		return nil, ErrMFAChallengeInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("load the session of the second step: %w", err)
	}
	if !sess.IsActive() || sess.UserID() != c.UserID || !sess.AuthMethod().IsFederated() || sess.IDPTenantID().IsZero() {
		return nil, ErrMFAChallengeInvalid
	}
	return sess, nil
}

// continueWithOwnFactor ends from and opens the session that follows it, with
// the proof of the account's own factor. It opens nothing else: the time of
// the sign-in, its end and the provider's own proof stay as they were. The
// code typed here is no step-up: a recent sign-in at the provider goes on to
// the new session as it was (carryProviderStepUp), and nothing else does.
func (s *AuthService) continueWithOwnFactor(ctx context.Context, u *userdom.User, from *sessiondom.Session, method, ip, ua string, limited bool) (*LoginResult, error) {
	res, err := s.completeLogin(ctx, u, ip, ua, from, func(next *sessiondom.Session) {
		if limited {
			next.SetSecondStepLimited(true)
		}
	})
	if errors.Is(err, sessiondom.ErrConnectionOff) || errors.Is(err, sessiondom.ErrSessionRevoked) {
		// Turned off, or from ended, meanwhile: the person signs in again.
		return nil, ErrMFAChallengeInvalid
	}
	if err != nil {
		return nil, err
	}
	// Storing the new session ended from with its refresh tokens.
	markSessionRevoked(ctx, s.revocations, s.revocationTTL(), from.ID().String(), s.logger.Error)
	s.carryProviderStepUp(ctx, from, res.SessionID, u.ID())
	s.audit(ctx, auditapp.AuditContext{
		TenantID: from.IDPTenantID().String(), ActorID: u.ID().String(), ActorEmail: u.Email(),
		ActorIP: ip, UserAgent: ua, SessionID: res.SessionID,
	}, auditapp.NewSuccessEvent(auditdom.ActionAuthStepUp, auditdom.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage("Two-factor code of the account confirmed for a single sign-on session").
		WithMetadata("method", method).
		WithMetadata("replaced_session_id", from.ID().String()))
	return res, nil
}

// ownFactorProvenInPlace reports whether the person proved the account's own
// second factor for this session, and still has it on.
func (s *AuthService) ownFactorProvenInPlace(ctx context.Context, sess *sessiondom.Session, userID shared.ID, tenantID string) (bool, error) {
	if sess.OwnFactorAt().IsZero() || s.mfaRepo == nil {
		return false, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return false, nil //nolint:nilerr // no organization: nothing was proven for it
	}
	return s.factorCounts(ctx, userID, tid, sess.SecondStepLimited())
}
