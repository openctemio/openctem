package auth

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/admission"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
)

// The decisions of a federated sign-in, each stored on its own: the tests of
// one decision do not need the others.

func (s *SSOService) findOrCreateUser(ctx context.Context, t *tenantdom.Tenant, info *SSOUserInfo, rp *resolvedProvider) (*userdom.User, error) {
	s.admitInSteps()
	return s.admit(ctx, func(bool) (*userdom.User, pendingAdmission, error) { return s.findPerson(ctx, t, info, rp) })
}

func (s *SSOService) adoptExistingUser(ctx context.Context, t *tenantdom.Tenant, u *userdom.User, info *SSOUserInfo,
	provider identityproviderdom.Provider) (*userdom.User, error) {
	s.admitInSteps()
	return s.admit(ctx, func(bool) (*userdom.User, pendingAdmission, error) {
		p, err := s.adoptExisting(ctx, t, u, info, provider)
		return u, p, err
	})
}

func (s *SSOService) ensureTenantMembership(ctx context.Context, u *userdom.User, t *tenantdom.Tenant, rp *resolvedProvider, email string) error {
	s.admitInSteps()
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

// members is a membership double that does not store an admission itself.
type members interface {
	CreateMembership(ctx context.Context, m *tenantdom.Membership) error
	GetMembership(ctx context.Context, userID, tenantID shared.ID) (*tenantdom.Membership, error)
}

// stepMembers writes the parts of an admission one after another. The
// membership comes first: it is refused without a free seat, and then nothing
// else may be left. When the account cannot be stored the membership is taken
// back, as the database does.
type stepMembers struct {
	members
	s *SSOService
}

func (m stepMembers) Admit(ctx context.Context, a admission.Admission) error {
	if a.Membership != nil {
		if err := m.CreateMembership(ctx, a.Membership); err != nil {
			return err
		}
	}
	if a.NewUser != nil {
		if err := m.s.userRepo.Create(ctx, a.NewUser); err != nil {
			if d, ok := m.members.(*cbMembers); ok {
				delete(d.created, a.NewUser.ID().String())
			}
			return fmt.Errorf("create user: %w", err)
		}
	}
	if a.Identity != nil {
		if err := m.s.identities.Create(ctx, a.Identity); err != nil {
			return fmt.Errorf("bind federated identity: %w", err)
		}
	}
	return nil
}

// admitInSteps is for a service that a test built without a membership store.
func (s *SSOService) admitInSteps() {
	if s.admissions == nil {
		m, _ := s.tenantMemberRepo.(members)
		s.admissions = stepMembers{m, s}
	}
}
