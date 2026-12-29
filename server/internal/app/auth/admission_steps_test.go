package auth

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/admission"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
)

// The decisions of a federated sign-in, each stored on its own: the tests of
// one decision do not need the others.

func (s *SSOService) findOrCreateUser(ctx context.Context, t *tenantdom.Tenant, info *SSOUserInfo, rp *resolvedProvider) (*userdom.User, error) {
	return s.admit(ctx, func(bool) (*userdom.User, pendingAdmission, error) { return s.findPerson(ctx, t, info, rp) })
}

func (s *SSOService) adoptExistingUser(ctx context.Context, t *tenantdom.Tenant, u *userdom.User, info *SSOUserInfo,
	provider identityproviderdom.Provider) (*userdom.User, error) {
	return s.admit(ctx, func(bool) (*userdom.User, pendingAdmission, error) {
		p, err := s.adoptExisting(ctx, t, u, info, provider)
		return u, p, err
	})
}

func (s *SSOService) ensureTenantMembership(ctx context.Context, u *userdom.User, t *tenantdom.Tenant, rp *resolvedProvider, email string) error {
	_, err := s.admit(ctx, func(bool) (*userdom.User, pendingAdmission, error) {
		var p pendingAdmission
		err := s.decideMembership(ctx, u, t, rp, email, &p)
		return u, p, err
	})
	return err
}

func storeAdmission(ctx context.Context, store admission.Store, u *userdom.User, ident *useridentity.Identity, m *tenantdom.Membership) error {
	return store.Admit(ctx, admission.Admission{NewUser: u, Identity: ident, Membership: m})
}
