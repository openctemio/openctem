package auth

// Account-only access tokens: docs/architecture/tenantless-account-space.md.

import (
	"context"
	"fmt"
	"time"

	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AccountTokenResult is an access token with no tenant and the rotated
// refresh token (for the httpOnly cookie only).
type AccountTokenResult struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
}

// AccountToken mints an access token without a tenant claim for any
// signed-in account, member of an organization or not. That token reaches
// only the account allow-list (middleware/tenantless.go): the caller's own
// profile, sign-in methods, second factor, sessions, preferences, invitations
// and organization creation where allowed. Every other route refuses it with
// 401 TENANT_REQUIRED, so it opens no organization data and skips none of an
// organization's sign-in rules (SSO, 2FA, verified e-mail): those are checked
// when the session asks for that organization's token (ExchangeToken).
// A person whose organization refuses this session (2FA not set up, its own
// IdP required, suspended) therefore still reaches their account settings and
// the one step that admits them, instead of holding no usable token.
// The refresh token is checked exactly as for an organization token (replay
// detection, active session and account) and is rotated in the same family
// with the rotation grace of /auth/refresh: it is the account-only session's
// refresh, so two tabs (or two web servers) refreshing at once, or a tab that
// missed a rotation, get the successor already issued instead of ending the
// session. The grace needs the browser's client binding; without it every
// re-presented token ends the session. The access token is bound to the same
// session, so signing out ends both.
func (s *AuthService) AccountToken(ctx context.Context, input AccountTokenInput) (*AccountTokenResult, error) {
	client := s.refreshGraceClient(input.UserAgent, input.ClientBinding)
	storedToken, graceSuccessor, sess, u, err := s.refreshForMintWithGrace(ctx, input.RefreshToken, "account_token", client, true)
	if err != nil {
		return nil, err
	}

	// Rotate before minting (atomically: a concurrent presentation of the
	// same token loses the race and, within the grace, gets this
	// successor). A failure to rotate refuses the request with the
	// presented token still the live one.
	newRefresh, graceSuccessor, err := s.rotateOrReuseSuccessor(ctx, storedToken, graceSuccessor, u, sess, client)
	if err != nil {
		return nil, err
	}

	accessToken, expiresAt, err := s.tokenGenerator.GenerateAccessToken(u.ID().String(), sess.ID().String(), "user")
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	sess.UpdateActivity()
	if err := s.sessionRepo.Update(ctx, sess); err != nil {
		s.logger.Error("failed to update session activity", "error", err)
	}

	if graceSuccessor != nil {
		s.logger.Info("refresh token re-presented within the rotation grace; successor handed out again",
			"session_id", sess.ID().String(), "flow", "account_token")
		s.auditRefreshGrace(ctx, sess, u.ID().String(), "", "account_token")
	}
	return &AccountTokenResult{AccessToken: accessToken, RefreshToken: newRefresh, ExpiresAt: expiresAt}, nil
}

// AccountTokenInput is the refresh token and the client presenting it (for
// the rotation grace: the user agent and the browser's client binding).
type AccountTokenInput struct {
	RefreshToken  string
	UserAgent     string
	ClientBinding string
}

// issueSuccessorRefreshToken issues the refresh token that replaces stored
// (already spent) in the same family and stores it.
func (s *AuthService) issueSuccessorRefreshToken(ctx context.Context, userID, email, name, sessionID string, stored *sessiondom.RefreshToken) (string, error) {
	raw, _, err := s.tokenGenerator.GenerateGlobalRefreshToken(userID, email, name, sessionID)
	if err != nil {
		return "", fmt.Errorf("failed to generate refresh token: %w", err)
	}
	uid, err := shared.IDFromString(userID)
	if err != nil {
		return "", fmt.Errorf("invalid user id: %w", err)
	}
	next, err := sessiondom.NewRefreshTokenInFamily(uid, stored.SessionID(), raw, stored.Family(), s.config.RefreshTokenDuration)
	if err != nil {
		return "", fmt.Errorf("failed to create refresh token: %w", err)
	}
	if err := s.refreshTokenRepo.Create(ctx, next); err != nil {
		return "", fmt.Errorf("failed to save refresh token: %w", err)
	}
	return raw, nil
}
