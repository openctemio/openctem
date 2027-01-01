package auth

// Session-bound step-up window (docs/architecture/step-up-reauth.md).
//
// POST /api/v1/auth/step-up verifies the user's proof (VerifyStepUp: TOTP when
// enrolled, else the password) and stamps sessions.step_up_at on the session
// that made the request. RequireRecentAuth then admits a sensitive request
// while the later of the session's sign-in and that stamp is younger than
// StepUpWindow. The stamp is server-side state of one session: it is not a
// client-held flag, cannot be replayed from another session, and is moved
// forward only by a new successful verification (reading it never extends it).

import (
	"context"
	"errors"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// StepUpWindow is how long a sign-in or a step-up unlocks sensitive actions
// in the same session (owner decision B7: 10 minutes, fixed, not sliding).
const StepUpWindow = 10 * time.Minute

// ErrStepUpUnavailable means this session cannot step up here: the account
// has neither TOTP nor a password (SSO-only: sign in again instead), or the
// session is not an active session of the user.
var ErrStepUpUnavailable = errors.New("step-up re-authentication unavailable for this session")

// StepUpSessionStore is the session state step-up needs. The PostgreSQL
// session repository implements it.
type StepUpSessionStore interface {
	MarkStepUp(ctx context.Context, sessionID, userID, tenantID shared.ID, at time.Time) (bool, error)
	RecentAuthAt(ctx context.Context, sessionID, userID, tenantID shared.ID) (time.Time, error)
	SpendRecentAuth(ctx context.Context, sessionID, userID, tenantID shared.ID, notBefore time.Time) (bool, error)
}

// providerAuthStore records what the identity provider of a session said
// about when it authenticated the person. The PostgreSQL session repository
// implements it; a store without it has no record of either.
type providerAuthStore interface {
	MarkProviderStepUp(ctx context.Context, sessionID, userID, tenantID shared.ID, at time.Time) (bool, error)
	MarkProviderAuthStated(ctx context.Context, sessionID, userID shared.ID) error
	ProviderAuthStated(ctx context.Context, sessionID, userID shared.ID) (bool, error)
	CarryProviderStepUp(ctx context.Context, fromID, toID, userID shared.ID) (bool, error)
}

// carryProviderStepUp keeps the proof of a sign-in at the provider on the
// session that follows from. Without it the person is asked to sign in again,
// so a failure does not stop the sign-in.
func (s *AuthService) carryProviderStepUp(ctx context.Context, from *sessiondom.Session, toID string, userID shared.ID) {
	st, ok := s.sessionRepo.(providerAuthStore)
	if !ok {
		return
	}
	id, err := shared.IDFromString(toID)
	if err == nil {
		_, err = st.CarryProviderStepUp(ctx, from.ID(), id, userID)
	}
	if err != nil {
		s.logger.Warn("could not keep the provider authentication on the next session", "error", logger.SanitizeError(err))
	}
}

// StepUpState tells the client what to ask for and whether the session is
// already inside the window.
type StepUpState struct {
	Method StepUpMethod `json:"method"`
	// ValidUntil is when the current window closes; nil when it is closed.
	ValidUntil *time.Time `json:"valid_until,omitempty"`
	// WindowSeconds is the length of a window opened by a step-up.
	WindowSeconds int `json:"window_seconds"`
}

func (s *AuthService) stepUpStore() StepUpSessionStore {
	st, _ := s.sessionRepo.(StepUpSessionStore)
	return st
}

func parseStepUpIDs(userID, sessionID string) (shared.ID, shared.ID, bool) {
	uid, err := shared.IDFromString(userID)
	if err != nil {
		return shared.ID{}, shared.ID{}, false
	}
	sid, err := shared.IDFromString(sessionID)
	if err != nil {
		return shared.ID{}, shared.ID{}, false
	}
	return uid, sid, true
}

// actedOn parses the organization an act is on; "" is an act on the account
// itself (the zero id).
func actedOn(tenantID string) (shared.ID, error) {
	if tenantID == "" {
		return shared.ID{}, nil
	}
	return shared.IDFromString(tenantID)
}

// RecentAuthAt returns when userID last authenticated in sessionID (sign-in
// or step-up), as it counts for an act on tenantID ("": on the account).
// ErrStepUpUnavailable when the session cannot be used.
func (s *AuthService) RecentAuthAt(ctx context.Context, userID, sessionID, tenantID string) (time.Time, error) {
	st := s.stepUpStore()
	uid, sid, ok := parseStepUpIDs(userID, sessionID)
	org, oerr := actedOn(tenantID)
	if st == nil || !ok || oerr != nil {
		return time.Time{}, ErrStepUpUnavailable
	}
	at, err := st.RecentAuthAt(ctx, sid, uid, org)
	if errors.Is(err, sessiondom.ErrSessionNotFound) {
		return time.Time{}, ErrStepUpUnavailable
	}
	return at, err
}

// SpendRecentAuth spends the session's latest proof for an action the
// organization asks for every time (stepup.ModeEveryTime): true once per
// proof given at or after notBefore. ErrStepUpUnavailable when the session
// cannot be used.
func (s *AuthService) SpendRecentAuth(ctx context.Context, userID, sessionID, tenantID string, notBefore time.Time) (bool, error) {
	st := s.stepUpStore()
	uid, sid, ok := parseStepUpIDs(userID, sessionID)
	org, oerr := actedOn(tenantID)
	if st == nil || !ok || oerr != nil {
		return false, ErrStepUpUnavailable
	}
	return st.SpendRecentAuth(ctx, sid, uid, org, notBefore)
}

// GetStepUpState reports the method the account needs and the open window.
func (s *AuthService) GetStepUpState(ctx context.Context, userID, sessionID, tenantID string) (*StepUpState, error) {
	method, err := s.StepUpMethodFor(ctx, userID, tenantID)
	if err != nil {
		return nil, err
	}
	state := &StepUpState{Method: method, WindowSeconds: int(StepUpWindow.Seconds())}
	at, err := s.RecentAuthAt(ctx, userID, sessionID, tenantID)
	if err != nil {
		if errors.Is(err, ErrStepUpUnavailable) {
			return state, nil
		}
		return nil, err
	}
	if until := at.Add(StepUpWindow); time.Now().Before(until) {
		state.ValidUntil = &until
	}
	return state, nil
}

// StepUp verifies proof for the signed-in user and opens a new window on the
// session that made the request. It returns when the window closes.
//
// An SSO-only account without TOTP has nothing to verify here: it gets
// ErrStepUpUnavailable and must sign in again (a fresh session is inside the
// window). That path never stamps the session, so a session cannot extend its
// own window without a new proof.
func (s *AuthService) StepUp(ctx context.Context, actx auditapp.AuditContext, userID, sessionID string, proof StepUpProof) (time.Time, error) {
	st := s.stepUpStore()
	uid, sid, ok := parseStepUpIDs(userID, sessionID)
	org, oerr := actedOn(actx.TenantID)
	if st == nil || !ok || oerr != nil {
		return time.Time{}, ErrStepUpUnavailable
	}
	// The session must be a live session of this user before a code or
	// password is spent on it.
	if _, err := st.RecentAuthAt(ctx, sid, uid, org); err != nil {
		if errors.Is(err, sessiondom.ErrSessionNotFound) {
			return time.Time{}, ErrStepUpUnavailable
		}
		return time.Time{}, err
	}
	method, err := s.StepUpMethodFor(ctx, userID, actx.TenantID)
	if err != nil {
		return time.Time{}, err
	}
	if method != StepUpTOTP && method != StepUpPassword {
		return time.Time{}, ErrStepUpUnavailable
	}

	if err := s.VerifyStepUp(ctx, userID, sessionID, actx.TenantID, proof); err != nil {
		if reason := StepUpFailureReason(err, method); reason != "" {
			s.audit(ctx, actx, auditapp.NewFailureEvent(auditdom.ActionAuthStepUpFailed, auditdom.ResourceTypeUser, userID, err).
				WithMessage("Step-up re-authentication failed").
				WithMetadata("method", string(method)).
				WithMetadata("reason", reason))
		}
		return time.Time{}, err
	}

	now := time.Now()
	marked, err := st.MarkStepUp(ctx, sid, uid, org, now)
	if err != nil {
		return time.Time{}, err
	}
	if !marked {
		return time.Time{}, ErrStepUpUnavailable
	}
	until := now.Add(StepUpWindow)
	s.audit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionAuthStepUp, auditdom.ResourceTypeUser, userID).
		WithMessage("Step-up re-authentication").
		WithMetadata("method", string(method)).
		WithMetadata("valid_until", until.UTC().Format(time.RFC3339)))
	return until, nil
}

// VerifySessionStepUp is VerifyStepUp for an action that carries its own
// proof (a sensor pairing approval): a code or password it accepts also
// opens the session's step-up window (opened, which the caller audits), exactly as StepUp does with the same
// proof. An identity-provider session proves itself by a recent sign-in,
// which already is the window; nothing is stamped for it. A window that
// cannot be opened does not refuse the action the proof was given for.
func (s *AuthService) VerifySessionStepUp(ctx context.Context, userID, sessionID, tenantID string, proof StepUpProof) (opened bool, err error) {
	if err := s.VerifyStepUp(ctx, userID, sessionID, tenantID, proof); err != nil {
		return false, err
	}
	if method, err := s.StepUpMethodFor(ctx, userID, tenantID); err != nil || (method != StepUpTOTP && method != StepUpPassword) {
		return false, nil //nolint:nilerr // the proof was accepted; only the window stays closed
	}
	uid, sid, ok := parseStepUpIDs(userID, sessionID)
	org, oerr := actedOn(tenantID)
	if st := s.stepUpStore(); st != nil && ok && oerr == nil {
		if opened, err = st.MarkStepUp(ctx, sid, uid, org, time.Now()); err != nil {
			s.logger.Warn("open the step-up window after an approval", "error", logger.SanitizeError(err))
		}
	}
	return opened, nil
}

// AuditStepUpRateLimited records a step-up refused by the rate limit before
// any proof was checked (reason rate_limited). The caller limits how often it
// is called per user, so a flood of refused requests is not a flood of rows.
func (s *AuthService) AuditStepUpRateLimited(ctx context.Context, actx auditapp.AuditContext, userID string) {
	s.audit(ctx, actx, auditapp.NewFailureEvent(auditdom.ActionAuthStepUpFailed, auditdom.ResourceTypeUser, userID, errStepUpRateLimited).
		WithMessage("Step-up re-authentication refused: too many attempts").
		WithMetadata("reason", StepUpReasonRateLimited))
}

var errStepUpRateLimited = errors.New("step-up rate limited")

// stampProviderAuthentication opens the step-up window of a session created
// by the organization's identity provider when the provider authenticated
// the user within StepUpWindow (id_token auth_time, SAML AuthnInstant). Such
// a session's recent authentication is the provider's authentication, not
// the moment the session was created (RecentAuthAt in the session store): a
// provider that signed the user in silently, from a session it remembered,
// leaves the window closed until the user re-authenticates.
func (s *SSOService) stampProviderAuthentication(ctx context.Context, sess *sessiondom.Session, authAt time.Time) {
	st, ok := s.sessionRepo.(StepUpSessionStore)
	if !ok || authAt.IsZero() {
		return
	}
	stated, records := s.sessionRepo.(providerAuthStore)
	if records {
		if err := stated.MarkProviderAuthStated(ctx, sess.ID(), sess.UserID()); err != nil {
			s.logger.Warn("could not record that the provider stated an authentication time", "error", logger.SanitizeError(err))
		}
	}
	now := time.Now()
	if authAt.After(now.Add(time.Minute)) || now.Sub(authAt) > StepUpWindow {
		return
	}
	var err error
	if records {
		_, err = stated.MarkProviderStepUp(ctx, sess.ID(), sess.UserID(), sess.IDPTenantID(), authAt)
	} else {
		_, err = st.MarkStepUp(ctx, sess.ID(), sess.UserID(), sess.IDPTenantID(), authAt)
	}
	if err != nil {
		s.logger.Warn("could not record the provider authentication time on the session", "error", logger.SanitizeError(err))
	}
}
