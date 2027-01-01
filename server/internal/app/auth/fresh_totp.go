package auth

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// Fresh authenticator code errors.
var (
	// ErrTOTPNotEnrolled: the account has no authenticator app (or the
	// platform has two-factor authentication turned off).
	ErrTOTPNotEnrolled = errors.New("no authenticator app is enrolled for this account")
)

// VerifyFreshTOTP checks a code from userID's authenticator app for an
// action that needs proof of presence with the second factor itself, not
// only a recent sign-in (an owner approving their own scope entry). A
// password does not do; a code is accepted once (the factor's step
// advances), and a wrong code counts towards the account lockout. tenantID is
// the organization of the action (empty: an act outside any organization): an
// authenticator that does not count there is none. It answers
// ErrTOTPNotEnrolled, ErrAccountLocked or ErrStepUpFailed.
func (s *AuthService) VerifyFreshTOTP(ctx context.Context, userID, tenantID, code string) error {
	if !s.mfaEnabled() {
		return ErrTOTPNotEnrolled
	}
	u, err := s.mfaUser(ctx, userID)
	if err != nil {
		return ErrStepUpFailed
	}
	if err := s.ownLocked(ctx, u.ID()); err != nil {
		return err
	}
	f, err := s.mfaRepo.GetFactor(ctx, u.ID())
	if errors.Is(err, mfa.ErrFactorNotFound) || (err == nil && !f.Enabled) {
		return ErrTOTPNotEnrolled
	}
	if err != nil {
		return err
	}
	counts := f.AccountWide()
	if tid, perr := shared.IDFromString(tenantID); perr == nil {
		counts = f.CountsIn(tid)
	}
	if !counts {
		return ErrTOTPNotEnrolled
	}
	ok, err := s.ownCheck(ctx, u.ID(), userdom.FailedLoginWrongCode, func() (bool, error) {
		return s.checkTOTP(ctx, f, code)
	})
	if err != nil {
		return err
	}
	if !ok {
		return ErrStepUpFailed
	}
	return nil
}
