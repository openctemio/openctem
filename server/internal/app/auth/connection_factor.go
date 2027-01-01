package auth

// The two-factor rule applied to what outlives a session: connected
// applications and API keys. docs/architecture/mcp-authorization.md.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

var errNoMFAAccess = errors.New("two-factor access store is not wired")

// SetMFAAccess wires the store that finds and ends access without a second
// factor.
func (s *AuthService) SetMFAAccess(r mfa.AccessRepository) { s.mfaAccess = r }

// SessionProof says what the session proved for the organization
// (mfa.Proof…), by the rules of mfaSatisfied. A caller without a session of
// this platform is mfa.ProofUnknown.
func (s *AuthService) SessionProof(ctx context.Context, userID, tenantID shared.ID, sessionID string) (string, error) {
	if !s.mfaEnabled() || sessionID == "" {
		return mfa.ProofUnknown, nil
	}
	sid, err := shared.IDFromString(sessionID)
	if err != nil {
		return "", fmt.Errorf("session for the second factor: %w", err)
	}
	sess, err := s.sessionRepo.GetByID(ctx, sid)
	if err != nil {
		return "", fmt.Errorf("load session for the second factor: %w", err)
	}
	if !sess.UserID().Equals(userID) {
		return "", fmt.Errorf("session for the second factor: %w", sessiondom.ErrSessionNotFound)
	}
	if sess.FederatedFor(tenantID.String()) {
		if sess.MFAEvidence() {
			return mfa.ProofFactor, nil
		}
		return mfa.ProofProvider, nil
	}
	if fed, proved := s.assuranceAt(ctx, sess, userID, tenantID.String()); fed {
		if proved {
			return mfa.ProofFactor, nil
		}
		return mfa.ProofNone, nil
	}
	if sess.AuthMethod().IsFederated() {
		return mfa.ProofNone, nil
	}
	enrolled, err := s.factorCounts(ctx, userID, tenantID, sess.SecondStepLimited())
	if err != nil {
		return "", err
	}
	if enrolled {
		return mfa.ProofFactor, nil
	}
	return mfa.ProofNone, nil
}

// factorCounts reports whether the account has an authenticator that counts in
// the organization. limited: the session's second step used one that counted
// only in some organizations.
func (s *AuthService) factorCounts(ctx context.Context, userID, tenantID shared.ID, limited bool) (bool, error) {
	f, err := s.mfaRepo.GetFactor(ctx, userID)
	if err != nil && !errors.Is(err, mfa.ErrFactorNotFound) {
		return false, fmt.Errorf("load mfa factor: %w", err)
	}
	return f.CountsFor(limited, tenantID), nil
}

// ConnectionAllowed reports whether a connection approved with proof meets
// the organization's two-factor rule now: its own, or the platform's once the
// grace period is over.
func (s *AuthService) ConnectionAllowed(ctx context.Context, userID, tenantID shared.ID, proof string) (bool, error) {
	if !s.mfaEnabled() || proof == mfa.ProofFactor {
		return true, nil
	}
	t, err := s.tenantRepo.GetByID(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("load tenant for 2FA policy: %w", err)
	}
	sec, err := t.SecuritySettingsStrict()
	if err != nil {
		return false, fmt.Errorf("read 2FA policy: %w", err)
	}
	req, err := s.mfaRequirementFor(ctx, userID, tenantID, sec)
	if err != nil {
		return false, err
	}
	if !req.Required || (!req.ByOrganization && time.Now().Before(req.DueAt)) {
		return true, nil
	}
	if proof != mfa.ProofUnknown {
		return proofMeets(proof, false, sec), nil
	}
	if enrolled, err := s.factorCounts(ctx, userID, tenantID, false); err != nil || enrolled {
		return enrolled, err
	}
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("load user for 2FA policy: %w", err)
	}
	return proofMeets(proof, companyAccount(u.PasswordHash() != nil, u.AuthProvider()), sec), nil
}

// proofMeets decides for a rule that covers the person. company: the account
// signs in only at an organization's own identity provider, which is all
// there is to go by when the proof was not recorded.
func proofMeets(proof string, company bool, sec tenantdom.SecuritySettings) bool {
	switch proof {
	case mfa.ProofFactor:
		return true
	case mfa.ProofProvider:
		return !sec.SSORequireMFAEvidence
	case mfa.ProofUnknown:
		return company && !sec.SSORequireMFAEvidence
	}
	return false
}

// companyAccount reports an account that has no password and no social
// provider: an organization's identity provider owns its second factor.
func companyAccount(hasPassword bool, p userdom.AuthProvider) bool {
	if hasPassword {
		return false
	}
	switch p {
	case userdom.AuthProviderLocal, userdom.AuthProviderGoogle, userdom.AuthProviderGitHub, userdom.AuthProviderMicrosoft:
		return false
	}
	return true
}

// CountWithoutFactor counts what sec, the organization's own rule, would end:
// connections and API keys of the members it covers who have no second factor.
func (s *AuthService) CountWithoutFactor(ctx context.Context, tenantID shared.ID, sec tenantdom.SecuritySettings) (connections, keys int, err error) {
	c, k, err := s.withoutFactor(ctx, tenantID, sec)
	return len(c), len(k), err
}

// EndWithoutFactor ends those connections, and the API keys when keysToo.
func (s *AuthService) EndWithoutFactor(ctx context.Context, tenantID, actorID shared.ID, sec tenantdom.SecuritySettings, keysToo bool) (connections, keys int, err error) {
	c, k, err := s.withoutFactor(ctx, tenantID, sec)
	if err != nil {
		return 0, 0, err
	}
	if !keysToo {
		k = nil
	}
	if len(c)+len(k) == 0 {
		return 0, 0, nil
	}
	return s.mfaAccess.End(ctx, tenantID, actorID, c, k)
}

func (s *AuthService) withoutFactor(ctx context.Context, tenantID shared.ID, sec tenantdom.SecuritySettings) (connections, keys []string, err error) {
	if !s.mfaEnabled() || (!sec.MFARequired && !sec.MFARequiredForAdmins) {
		return nil, nil, nil
	}
	if s.mfaAccess == nil {
		return nil, nil, errNoMFAAccess
	}
	cs, ks, err := s.mfaAccess.WithoutFactor(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	pick := func(list []mfa.Access) (ids []string) {
		for _, a := range list {
			if sec.RequiresMFAByOrganization(a.Role, a.AboveMember) &&
				!proofMeets(a.Proof, companyAccount(a.HasPassword, userdom.AuthProvider(a.Provider)), sec) {
				ids = append(ids, a.ID)
			}
		}
		return ids
	}
	return pick(cs), pick(ks), nil
}
