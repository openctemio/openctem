package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CompanySetup says how an owner without a password, who came in through a
// company sign-in, sets up an authenticator in one organization.
type CompanySetup struct {
	// Reason is why no code can be mailed (SetupReason...), "" when it can.
	Reason string
	// SignInFirst: the last sign-in at the provider is too old for a mailed
	// code.
	SignInFirst bool
}

// CompanySetupFor answers for the account behind userID, in this session and
// organization. nil: not an account without a password and without a sign-in of
// its own. It reads only the signed-in account and sends nothing.
func (s *AuthService) CompanySetupFor(ctx context.Context, userID, sessionID, tenantID string) (*CompanySetup, error) {
	_, company, err := s.companyUser(ctx, userID)
	if err != nil || !company {
		return nil, err
	}
	other := &CompanySetup{Reason: SetupReasonOtherOrganization}
	c, err := s.companyOwner(ctx, userID, sessionID)
	switch {
	case errors.Is(err, ErrMFANotSupported):
		return other, nil
	case err != nil:
		return nil, err
	case c.tenant.String() != tenantID:
		return other, nil
	}
	if reason := s.mailRefused(ctx, c); reason != "" {
		return &CompanySetup{Reason: reason}, nil
	}
	err = s.signedInRecently(ctx, c)
	var needed *SetupCodeNeededError
	switch {
	case err == nil:
		return &CompanySetup{}, nil
	case errors.Is(err, ErrReauthRequired):
		return &CompanySetup{SignInFirst: true}, nil
	case errors.As(err, &needed):
		return &CompanySetup{Reason: needed.Reason}, nil
	}
	return nil, err
}

// SignInConnection is the connection the session signed in through and the
// organization the connection belongs to. Both are zero for a session of the
// person's own sign-in.
func (s *AuthService) SignInConnection(ctx context.Context, userID, sessionID string) (connection, organization shared.ID, err error) {
	var none shared.ID
	sid, perr := shared.IDFromString(sessionID)
	if perr != nil || s.sessionRepo == nil {
		return none, none, nil //nolint:nilerr // no session: no connection
	}
	sess, err := s.sessionRepo.GetByID(ctx, sid)
	if err != nil {
		return none, none, fmt.Errorf("failed to get session: %w", err)
	}
	if sess.UserID().String() != userID || !sess.AuthMethod().IsFederated() {
		return none, none, nil
	}
	return sess.IDPConnectionID(), sess.IDPTenantID(), nil
}

// AnotherOwnerHasCode reports whether an active owner other than userID has an
// authenticator that counts in the organization. It names nobody.
func (s *AuthService) AnotherOwnerHasCode(ctx context.Context, tenantID, userID string) (bool, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil || s.ownerLister == nil {
		return false, nil //nolint:nilerr // nobody to report
	}
	owners, err := s.ownerLister.ListActiveOwners(ctx, tid)
	if err != nil {
		return false, fmt.Errorf("list owners: %w", err)
	}
	for _, o := range owners {
		if o.UserID.String() == userID {
			continue
		}
		method, err := s.StepUpMethodFor(ctx, o.UserID.String(), tenantID)
		if err != nil {
			return false, err
		}
		if method == StepUpTOTP {
			return true, nil
		}
	}
	return false, nil
}
