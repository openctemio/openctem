package auth

import (
	"context"
	"errors"
	"time"

	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// One answer for a refused organization sign-in
// (docs/specs/organization-sign-in-one-answer.md). Accounts are shared by every
// organization and each organization runs its own identity provider, so an
// answer that depends on the account would tell an organization which
// addresses have one here.

// ErrSSOSignInRefused is the one answer to a person whom the identity provider
// authenticated and whom the organization does not let in. The reason is in
// the server log only: this error never wraps it.
var ErrSSOSignInRefused = errors.New("this sign-in opens no account in this organization")

// refusalFloor is the shortest time from the verified identity to a refusal.
// The checks differ in a few database reads, which stay well below it.
const refusalFloor = 300 * time.Millisecond

// accountRefusals are the refusals that depend on what the installation knows
// about the person.
var accountRefusals = []error{
	ErrSSONotAMember, ErrSSOFederatedNotMember,
	ErrAccountLinkRequiresVerification, ErrSSOFederatedTakeover, ErrSSOFederatedDomainUnverified,
	ErrSSODifferentMethod, ErrFederatedIdentityConflict,
}

// refuseSignIn turns a refusal that depends on the account into the one
// answer, no sooner than refusalFloor after verified, the moment the identity
// was verified. Any other error is returned as it is.
func (s *SSOService) refuseSignIn(ctx context.Context, t *tenantdom.Tenant, verified time.Time, err error) error {
	var reason error
	for _, r := range accountRefusals {
		if errors.Is(err, r) {
			reason = r
			break
		}
	}
	if reason == nil {
		return err
	}
	// The fixed reason only: the text around it may quote an address or the
	// identity provider.
	s.logger.Warn("organization sign-in refused", "tenant_id", t.ID().String(), "reason", logger.SanitizeError(reason))

	if wait := time.Until(verified.Add(s.refusalFloor)); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	return ErrSSOSignInRefused
}
