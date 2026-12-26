package server

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// moveFollowers says what follows the move of a finding outside it: the
// linked ticket and the automations of the organization.
type moveFollowers struct {
	tickets     *postgres.TicketingSyncSettingsRepository
	automations *automation.WorkflowEventDispatcher
}

var _ finding.MoveFollowers = moveFollowers{}

func (m moveFollowers) TicketsFollow(ctx context.Context, tenantID shared.ID) (bool, error) {
	if m.tickets == nil {
		return false, nil
	}
	return m.tickets.AnyTicketFollows(ctx, tenantID)
}

func (m moveFollowers) AutomationsFollow(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) (bool, error) {
	if m.automations == nil {
		return false, nil
	}
	return m.automations.StatusChangeStarts(ctx, tenantID, findings)
}

// ConfirmIsFollowed: either follows when a finding is confirmed.
func (m moveFollowers) ConfirmIsFollowed(ctx context.Context, tenantID shared.ID) (bool, error) {
	if on, err := m.TicketsFollow(ctx, tenantID); on || err != nil {
		return on, err
	}
	if m.tickets != nil {
		if on, err := m.tickets.AnyIssueAt(ctx, tenantID, vulnerability.FindingStatusConfirmed.String()); on || err != nil {
			return on, err
		}
	}
	return m.AutomationsFollow(ctx, tenantID, nil)
}
