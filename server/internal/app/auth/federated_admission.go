package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/admission"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
)

// Admission of a person whom an organization's identity provider names for the
// first time (docs/specs/organization-sign-in-one-answer.md, R7 and R8). Up to
// three things are written: the account, the link to the identity and the
// membership. They are written together or not at all, and only once it is
// decided that the person gets in.

// pendingAdmission is a decided but unwritten admission.
type pendingAdmission struct {
	admission.Admission
	// answer is returned once the admission is stored (nil: signed in).
	answer error
	// written runs in order once the admission is stored.
	written []func()
}

func (p *pendingAdmission) after(f func()) { p.written = append(p.written, f) }

// admit decides about a person and stores the decision. When storing fails,
// another sign-in of the same person may have been first: the decision is made
// once more, by the same checks, on what is stored now. A refusal stores
// nothing.
func (s *SSOService) admit(ctx context.Context,
	decide func(again bool) (*userdom.User, pendingAdmission, error)) (*userdom.User, error) {
	for _, again := range []bool{false, true} {
		u, p, err := decide(again)
		if err != nil {
			return nil, err
		}
		if err = s.store(ctx, p.Admission); err != nil {
			if again {
				return nil, admissionError(err)
			}
			continue // also without a free seat: the other sign-in may have taken it
		}
		for _, f := range p.written {
			f()
		}
		if p.answer != nil {
			return nil, p.answer
		}
		return u, nil
	}
	return nil, ErrSSONotAMember // not reached: the second round returns
}

func (s *SSOService) store(ctx context.Context, a admission.Admission) error {
	if a.Empty() {
		return nil
	}
	if err := s.admissionStore().Admit(ctx, a); err != nil {
		return err
	}
	if a.Identity != nil {
		s.logger.Info("federated identity bound to account", "user_id", a.Identity.UserID.String(), "issuer", a.Identity.Key.Issuer)
	}
	return nil
}

// admissionError is the answer to an admission that could not be stored. No
// free seat (limits.ErrLimitReached) stays as it is.
func admissionError(err error) error {
	switch {
	case errors.Is(err, useridentity.ErrConflict):
		return ErrFederatedIdentityConflict
	case errors.Is(err, tenantdom.ErrBreakGlassMembership):
		return ErrSSONotAMember
	}
	return fmt.Errorf("store admission: %w", err)
}

// admissionStore is the membership store, which stores an admission in one
// transaction (postgres.TenantRepository).
func (s *SSOService) admissionStore() admission.Store {
	if store, ok := s.tenantMemberRepo.(admission.Store); ok {
		return store
	}
	return stepAdmissions{s}
}

// newIdentity is the link of an account to an identity an organization's
// provider signed in with, used now.
func (s *SSOService) newIdentity(u *userdom.User, key useridentity.Key) (*useridentity.Identity, error) {
	if s.identities == nil {
		return nil, errIdentityStoreMissing
	}
	ident, err := useridentity.New(u.ID(), key)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	ident.Source, ident.LastUsedAt = useridentity.SourceSSO, &now
	return ident, nil
}

// stepAdmissions writes the parts one after another, for a membership store
// that cannot store an admission (test doubles). The membership comes first: it
// is refused without a free seat, and then nothing else may be left.
type stepAdmissions struct{ s *SSOService }

func (a stepAdmissions) Admit(ctx context.Context, adm admission.Admission) error {
	if adm.Membership != nil {
		if err := a.s.tenantMemberRepo.CreateMembership(ctx, adm.Membership); err != nil {
			return err
		}
	}
	if adm.NewUser != nil {
		if err := a.s.userRepo.Create(ctx, adm.NewUser); err != nil {
			return fmt.Errorf("create user: %w", err)
		}
	}
	if adm.Identity != nil {
		if err := a.s.identities.Create(ctx, adm.Identity); err != nil {
			return fmt.Errorf("bind federated identity: %w", err)
		}
	}
	return nil
}
