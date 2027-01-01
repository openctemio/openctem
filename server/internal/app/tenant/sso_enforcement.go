package tenant

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Preconditions of turning Require SSO on. Both exist so that an organization
// that enforces SSO can always still be entered: the IdP path has been proven
// by an administrator, and an owner with their own password and second factor
// can use break-glass.
var (
	// ErrSSOEnforceNeedsAdminSignIn: no owner or admin has signed in through
	// the organization's identity provider yet.
	ErrSSOEnforceNeedsAdminSignIn = fmt.Errorf("%w: cannot enforce SSO — an owner or admin must sign in through the identity provider once first", shared.ErrValidation)
	// ErrSSOEnforceNeedsOwnerSecondFactor: no owner could get in without the
	// identity provider. Only the requirement is refused; signing in through
	// the provider is not affected.
	ErrSSOEnforceNeedsOwnerSecondFactor = fmt.Errorf("%w: single sign-on keeps working, but it cannot be required yet: if it broke, no one could get in. That needs an owner with their own password and two-factor authentication. An owner invited by email can set a password with \"Forgot password\"", shared.ErrValidation)
)

// SetSSOEnforcementStore wires the store behind the Require SSO guard.
func (s *TenantService) SetSSOEnforcementStore(st SSOEnforcementStore) { s.ssoStore = st }

// requireSSOEnforcePreconditions refuses turning Require SSO on until an
// administrator has signed in through the IdP and an owner has a second
// factor. Fail closed: an unwired store or a lookup error refuses.
func (s *TenantService) requireSSOEnforcePreconditions(ctx context.Context, tenantID shared.ID) error {
	if s.ssoStore == nil {
		return ErrSSOEnforceNeedsAdminSignIn
	}
	signedIn, err := s.ssoStore.HasAdminSSOSignIn(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("failed to check administrator SSO sign-in: %w", err)
	}
	if !signedIn {
		return ErrSSOEnforceNeedsAdminSignIn
	}
	hasFactor, err := s.ssoStore.HasOwnerWithSecondFactor(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("failed to check owner second factor: %w", err)
	}
	if !hasFactor {
		return ErrSSOEnforceNeedsOwnerSecondFactor
	}
	return nil
}

// SSOEnforcementReadiness is what the console shows before Require SSO is
// turned on: the two preconditions and what revoking at enable would end.
type SSOEnforcementReadiness struct {
	AdminSSOSignIn    bool `json:"admin_sso_signin"`
	OwnerSecondFactor bool `json:"owner_second_factor"`
	APIKeys           int  `json:"api_keys"`
	ConnectorGrants   int  `json:"connector_grants"`
}

// SSOEnforcementReadiness reads the state of the Require SSO preconditions.
func (s *TenantService) SSOEnforcementReadiness(ctx context.Context, tenantID shared.ID) (*SSOEnforcementReadiness, error) {
	if s.ssoStore == nil {
		return nil, errors.New("sso enforcement store is not wired")
	}
	var r SSOEnforcementReadiness
	var err error
	if r.AdminSSOSignIn, err = s.ssoStore.HasAdminSSOSignIn(ctx, tenantID); err != nil {
		return nil, fmt.Errorf("failed to check administrator SSO sign-in: %w", err)
	}
	if r.OwnerSecondFactor, err = s.ssoStore.HasOwnerWithSecondFactor(ctx, tenantID); err != nil {
		return nil, fmt.Errorf("failed to check owner second factor: %w", err)
	}
	if r.APIKeys, r.ConnectorGrants, err = s.ssoStore.CountCredentials(ctx, tenantID); err != nil {
		return nil, fmt.Errorf("failed to count credentials: %w", err)
	}
	return &r, nil
}
