package server

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// members answers who and which groups belong to an organization.
type members interface {
	IsActiveTenantMember(ctx context.Context, tenantID, userID shared.ID) (bool, error)
	IsGroupInTenant(ctx context.Context, tenantID, groupID shared.ID) (bool, error)
}

// assignablePeople answers who work can be assigned to: the active members of the
// organization, without its AI agents (docs/specs/ai-question-results.md).
type assignablePeople struct {
	members
	ai interface {
		IsAIAgent(ctx context.Context, tenantID, userID shared.ID) (bool, error)
	}
}

// IsActiveTenantMember implements the assignee checks of tasks and campaigns.
func (p assignablePeople) IsActiveTenantMember(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	if ok, err := p.members.IsActiveTenantMember(ctx, tenantID, userID); err != nil || !ok {
		return false, err
	}
	ai, err := p.ai.IsAIAgent(ctx, tenantID, userID)
	return err == nil && !ai, err
}
