package auth

// The self-service two-factor calls of a signed-in person. An account that
// signs in only through a company's identity provider takes the emailed or
// setup code where everybody else gives the password.

import (
	"context"
	"errors"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// ErrCurrentPasswordRequired is a request without the password from an account
// that has to send one. It is not a wrong password and counts as none.
var ErrCurrentPasswordRequired = errors.New("current password is required")

// companyUser returns the account when it has no sign-in but a company's.
func (s *AuthService) companyUser(ctx context.Context, userID string) (*userdom.User, bool, error) {
	if !s.mfaEnabled() || s.identities == nil {
		return nil, false, nil
	}
	u, err := s.mfaUser(ctx, userID)
	if err != nil {
		return nil, false, err
	}
	company, err := s.isCompanyAccount(ctx, u)
	return u, company, err
}

// GetMFAStatusForSession is GetMFAStatus as this session sees it: for a
// company account it says what the setup call would then do.
func (s *AuthService) GetMFAStatusForSession(ctx context.Context, userID, sessionID string) (*MFAStatus, error) {
	u, company, err := s.companyUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !company {
		return s.GetMFAStatus(ctx, userID)
	}
	st := &MFAStatus{}
	if err := s.fillMFAStatus(ctx, u, st); err != nil {
		return nil, err
	}
	// Turning it off takes a password.
	st.CanTurnOff = false
	switch _, err := s.companyOwner(ctx, userID, sessionID); {
	case err == nil:
		st.CompanySetup = true
	case !errors.Is(err, ErrMFANotSupported):
		return nil, err
	}
	st.Supported = st.CompanySetup || st.Enabled
	return st, nil
}

// BeginMFASetupForSession starts enrollment.
func (s *AuthService) BeginMFASetupForSession(ctx context.Context, actx auditapp.AuditContext, userID string, proof SetupProof, setupToken string) (*MFASetup, error) {
	_, company, err := s.companyUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if company {
		return s.BeginMFASetupWithProof(ctx, actx, userID, actx.SessionID, proof, setupToken)
	}
	return s.BeginMFASetup(ctx, userID, setupToken)
}

// EnableMFAForSession confirms enrollment.
func (s *AuthService) EnableMFAForSession(ctx context.Context, actx auditapp.AuditContext, userID, password string, proof SetupProof, setupToken, code string) ([]string, error) {
	_, company, err := s.companyUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if company {
		codes, _, err := s.EnableMFAWithProof(ctx, actx, userID, actx.SessionID, proof, setupToken, code)
		return codes, err
	}
	if password == "" {
		return nil, ErrCurrentPasswordRequired
	}
	return s.EnableMFA(ctx, actx, userID, password, code)
}

// ReplaceMFAForSession starts replacing the authenticator.
func (s *AuthService) ReplaceMFAForSession(ctx context.Context, actx auditapp.AuditContext, userID, password string, proof SetupProof, code, setupToken string) (*MFASetup, error) {
	_, company, err := s.companyUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if company {
		return s.BeginMFAReplacementWithProof(ctx, actx, userID, actx.SessionID, proof, code, setupToken)
	}
	if password == "" {
		return nil, ErrCurrentPasswordRequired
	}
	return s.BeginMFAReplacement(ctx, userID, password, code, setupToken)
}

// ConfirmReplaceMFAForSession makes the new authenticator the only one.
func (s *AuthService) ConfirmReplaceMFAForSession(ctx context.Context, actx auditapp.AuditContext, userID, setupToken, code string) ([]string, error) {
	_, company, err := s.companyUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if company {
		return s.ConfirmMFAReplacementWithProof(ctx, actx, userID, actx.SessionID, setupToken, code)
	}
	return s.ConfirmMFAReplacement(ctx, actx, userID, code)
}
