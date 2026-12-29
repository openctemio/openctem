package auth

// Refused sign-ins that leave nothing on an account are handed to a recorder,
// so that a platform administrator can look the address up later
// (docs/specs/refused-sign-ins-stay-visible.md). The recorder only notes the
// try in memory: the answer and the time it takes stay as they are.

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
)

// SetRefusedSignInRecorder wires the record of refused sign-ins (nil: none).
func (s *AuthService) SetRefusedSignInRecorder(r refusedsignin.Recorder) { s.refused = r }

// SetRefusedSignInRecorder wires the record of refused sign-ins (nil: none).
func (s *OAuthService) SetRefusedSignInRecorder(r refusedsignin.Recorder) { s.refused = r }

func recordRefused(ctx context.Context, r refusedsignin.Recorder, address string, reason refusedsignin.Reason) {
	if r != nil && reason != "" {
		r.Record(ctx, address, reason)
	}
}

// socialRefusal is the reason of a refused social sign-in, or "" when err is
// not about the address (a provider or database failure).
func socialRefusal(err error) refusedsignin.Reason {
	switch {
	case errors.Is(err, ErrSignupSSORequired), errors.Is(err, ErrOAuthUseOrgSSO):
		return refusedsignin.SocialUseOrganization
	case errors.Is(err, ErrSignupNotAvailable):
		return refusedsignin.SocialSignUpClosed
	case errors.Is(err, ErrOAuthAccountExists):
		return refusedsignin.SocialOtherSignIn
	case errors.Is(err, ErrEmailNotAuthoritative):
		return refusedsignin.SocialAddressUnproven
	}
	return ""
}
