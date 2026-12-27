package aianalysis

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// campaignScope is the pentest campaign's part of who may read a finding: the
// caller of the request is on the team of the finding's campaign, not its client,
// or it has none.
type campaignScope interface {
	AssertAIAnswer(ctx context.Context, tenantID, findingID shared.ID) error
}

var _ campaignScope = (*datascope.Enforcer)(nil)

// assertReader refuses a finding viewerID, the caller of the request, may not
// open, by the rule of the finding's own routes (middleware.DataScopeGuard): in
// their data scope and in their pentest campaign. What an AI agent read and
// proposed about a finding is as closed as the finding. A scope that cannot
// answer for the campaign answers no.
func (s *Service) assertReader(ctx context.Context, tenantID, viewerID, findingID shared.ID) error {
	campaigns, ok := s.scope.(campaignScope)
	if !ok {
		return fmt.Errorf("%w: finding not found", shared.ErrNotFound)
	}
	if err := s.scope.AssertFindingForUser(ctx, tenantID, viewerID, findingID); err != nil {
		return err
	}
	return campaigns.AssertAIAnswer(ctx, tenantID, findingID)
}
