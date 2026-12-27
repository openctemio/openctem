package tenant

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// InvitationMailReader reads what is stored about an invitation's e-mail.
type InvitationMailReader interface {
	InvitationMailRecord(ctx context.Context, tenantID, invitationID shared.ID) (tenantdom.InvitationMailRecord, error)
}

// InvitationMailAvailability reports whether a mail server is set up that
// would carry an invitation of the organization.
type InvitationMailAvailability interface {
	CanSendInvitation(ctx context.Context, tenantID string) bool
}

// SetInvitationMail wires the reading of invitation e-mail results.
func (s *TenantService) SetInvitationMail(r InvitationMailReader, a InvitationMailAvailability) {
	s.invitationMail, s.mailAvailability = r, a
}

// InvitationMail returns what became of the invitation's e-mail. An invitation
// of another organization is not found, like one that does not exist.
func (s *TenantService) InvitationMail(ctx context.Context, tenantID shared.ID, invitationID string) (tenantdom.InvitationMailResult, error) {
	id, err := shared.IDFromString(invitationID)
	if err != nil {
		return tenantdom.InvitationMailResult{}, fmt.Errorf("%w: invalid invitation id format", shared.ErrValidation)
	}
	if _, err := s.repo.GetInvitationByID(ctx, tenantID, id); err != nil {
		return tenantdom.InvitationMailResult{}, err
	}
	var rec tenantdom.InvitationMailRecord
	if s.invitationMail != nil {
		if rec, err = s.invitationMail.InvitationMailRecord(ctx, tenantID, id); err != nil {
			return tenantdom.InvitationMailResult{}, err
		}
	}
	res := rec.Result()
	if res.State == tenantdom.InvitationMailUnknown && s.mailAvailability != nil &&
		!s.mailAvailability.CanSendInvitation(ctx, tenantID.String()) {
		res.State = tenantdom.InvitationMailNotConfigured
	}
	return res, nil
}
