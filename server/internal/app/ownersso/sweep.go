package ownersso

import (
	"context"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
)

const (
	// draftKept is how long a setup nobody touches is kept.
	draftKept  = 30 * 24 * time.Hour
	sweepBatch = 500
)

// SweepStaleDrafts throws away the setups of every organization that nobody has
// changed or tested for 30 days.
func (s *Service) SweepStaleDrafts(ctx context.Context, now time.Time) (int, error) {
	gone, err := s.d.Drafts.DeleteStaleForPlatform(ctx, now.Add(-draftKept), sweepBatch)
	if err != nil {
		return 0, fmt.Errorf("sweep stale sign-in setups: %w", err)
	}
	for _, d := range gone {
		s.audit(ctx, auditapp.AuditContext{TenantID: d.TenantID.String(), ActorEmail: "system:stale-sign-in-setup"},
			auditapp.NewSuccessEvent(auditdom.ActionSSODraftDiscarded, auditdom.ResourceTypeIdentityProvider, d.ID.String()).
				WithMessage("Unfinished sign-in setup removed after 30 days").
				WithMetadata("provider", string(d.Provider)).
				WithMetadata("revision", d.Revision))
	}
	return len(gone), nil
}
