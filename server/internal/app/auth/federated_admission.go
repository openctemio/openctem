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
// first time (docs/specs/organization-sign-in-one-answer.md, R8 and R9). Up to
// three things are written: the account, the link to the identity and the
// membership. They are written together or not at all, and only once it is
// decided that the person gets in.

// errAdmissionStoreMissing refuses a new person when no store is wired that
// writes an admission in one step.
var errAdmissionStoreMissing = errors.New("admission store not configured")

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
	if s.admissions == nil {
		return errAdmissionStoreMissing
	}
	if err := s.admissions.Admit(ctx, a); err != nil {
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

// newIdentity is the link of an account to an identity an organization's
// provider signed in with, used now. It logs why it could not be made: the
// answer to the person does not say it.
func (s *SSOService) newIdentity(u *userdom.User, key useridentity.Key) (*useridentity.Identity, error) {
	if s.identities == nil {
		s.logger.Error("federated login: no store for the link", "user_id", u.ID().String(), "error", errIdentityStoreMissing)
		return nil, errIdentityStoreMissing
	}
	ident, err := useridentity.New(u.ID(), key)
	if err != nil {
		s.logger.Error("federated login: the link could not be made", "user_id", u.ID().String(), "issuer", key.Issuer, "error", err)
		return nil, err
	}
	now := time.Now().UTC()
	ident.Source, ident.LastUsedAt = useridentity.SourceSSO, &now
	return ident, nil
}
