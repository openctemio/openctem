package ownersso

import (
	"context"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/logger"
)

var _ authapp.DraftTests = (*Service)(nil)

// Get reads a setup of one organization for its test sign-in.
func (s *Service) Get(ctx context.Context, tenantID, id shared.ID) (*ssodraft.Draft, error) {
	return s.d.Drafts.Get(ctx, tenantID, id)
}

// FinishedTest stores how a test of revision ended. A pass or a failure of a
// revision that moved on writes nothing to the setup.
func (s *Service) FinishedTest(ctx context.Context, tenantID, id shared.ID, revision int, o ssodraft.TestOutcome) error {
	result := "failed"
	switch {
	case o.Passed:
		result = "passed"
		t := ssodraft.Test{By: o.By, Account: o.Account, WorkspaceDomain: o.WorkspaceDomain, At: o.At}
		recorded, err := s.d.Drafts.RecordPass(ctx, tenantID, id, revision, t)
		if err != nil {
			return err
		}
		if recorded {
			s.announceWaiting(ctx, tenantID, id, revision, o.By)
		}
	case o.ClearsPass:
		if err := s.d.Drafts.ClearPass(ctx, tenantID, id, revision); err != nil {
			return err
		}
	}
	event := auditapp.NewSuccessEvent(auditdom.ActionSSODraftTested, auditdom.ResourceTypeIdentityProvider, id.String()).
		WithMessage("Sign-in setup tested").
		WithMetadata("revision", revision).
		WithMetadata("result", result)
	if o.Reason != "" {
		event = event.WithMetadata("reason", o.Reason)
	}
	// The provider is read for the entry; a setup discarded meanwhile has none.
	if d, err := s.d.Drafts.Get(ctx, tenantID, id); err == nil {
		event = event.WithMetadata("provider", string(d.Provider))
	}
	s.audit(ctx, auditapp.AuditContext{TenantID: tenantID.String(), ActorID: o.By.String()}, event)
	return nil
}

// announceWaiting tells the owners, once per revision, about a setup that a
// person who is not an owner tested. The test is stored by now: what fails here
// is logged and undoes nothing.
func (s *Service) announceWaiting(ctx context.Context, tenantID, id shared.ID, revision int, tester shared.ID) {
	if s.d.Notices == nil || s.d.TurnOns == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	f, err := s.d.TurnOns.Facts(ctx, tenantID, id)
	if err != nil {
		s.log.Error("read a tested sign-in setup", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return
	}
	if f.TestedByRole == roleOwner || f.Draft.Revision != revision {
		return
	}
	first, err := s.d.Drafts.MarkNotified(ctx, tenantID, id, revision)
	if err != nil {
		s.log.Error("note a sign-in setup notice", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return
	}
	if first {
		s.d.Notices.DraftWaiting(ctx, authapp.DraftNotice{
			TenantID: tenantID, Provider: string(f.Draft.Provider),
			PreparedBy: f.Draft.PreparedBy, PreparedByName: f.PreparedByName, ActorID: tester,
		})
	}
}

// announceSentBack tells the preparer that an owner sent their setup back.
func (s *Service) announceSentBack(ctx context.Context, a Actor, id shared.ID) {
	if s.d.Notices == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	f, err := s.d.TurnOns.Facts(ctx, a.TenantID, id)
	if err != nil {
		s.log.Error("read a sent back sign-in setup", "tenant_id", a.TenantID.String(), "error", logger.SanitizeError(err))
		return
	}
	s.d.Notices.DraftSentBack(ctx, authapp.DraftNotice{
		TenantID: a.TenantID, Provider: string(f.Draft.Provider),
		PreparedBy: f.Draft.PreparedBy, PreparedByName: f.PreparedByName, ActorID: a.UserID,
	})
}
