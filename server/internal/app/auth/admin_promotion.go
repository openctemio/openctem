package auth

// The account facts the admin console checks before an existing account is
// promoted to platform administrator, and again when it accepts
// (docs/architecture/admin-promotion.md).

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// PromotionAccountByEmail returns the account with this email and whether its
// two-step sign-in (an enabled authenticator app) is on. An unknown email is
// a shared.ErrNotFound error.
func (s *AuthService) PromotionAccountByEmail(ctx context.Context, email string) (*userdom.User, bool, error) {
	u, err := s.userRepo.GetByEmail(ctx, email)
	if err != nil {
		return nil, false, err
	}
	on, err := s.TwoStepEnabled(ctx, u.ID())
	return u, on, err
}

// PromotionAccountByID is PromotionAccountByEmail by account id.
func (s *AuthService) PromotionAccountByID(ctx context.Context, userID shared.ID) (*userdom.User, bool, error) {
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, false, err
	}
	on, err := s.TwoStepEnabled(ctx, u.ID())
	return u, on, err
}

// TwoStepEnabled reports whether the account has an enabled authenticator
// app. With two-step sign-in unavailable on the platform it is false.
func (s *AuthService) TwoStepEnabled(ctx context.Context, userID shared.ID) (bool, error) {
	if !s.mfaEnabled() {
		return false, nil
	}
	f, err := s.mfaRepo.GetFactor(ctx, userID)
	if errors.Is(err, mfa.ErrFactorNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// One that counts only in some organizations does not count at the console.
	return f.AccountWide(), nil
}
