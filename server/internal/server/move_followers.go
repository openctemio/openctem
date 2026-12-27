package server

import (
	"context"
	"slices"

	"github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/ticketing"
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

// TicketsFollow decides for each linked provider: a GitHub issue is opened or
// closed with its finding, any other ticket moves only where a connection is
// set to, and gets a comment with the result of a check where one is set to.
func (m moveFollowers) TicketsFollow(ctx context.Context, tenantID shared.ID, moved, checked []*vulnerability.Finding) (bool, error) {
	if m.tickets == nil {
		return false, nil
	}
	f, err := m.tickets.TicketFollowers(ctx, tenantID)
	if err != nil {
		return false, err
	}
	linked := func(github bool) func(*vulnerability.Finding) bool {
		return func(v *vulnerability.Finding) bool {
			return len(v.WorkItemURIs()) > 0 && ticketing.LinksGitHubIssue(v.WorkItemURIs()) == github
		}
	}
	return f.GitHub && slices.ContainsFunc(moved, linked(true)) ||
		f.Moves && slices.ContainsFunc(moved, linked(false)) ||
		f.Comments && slices.ContainsFunc(checked, linked(false)), nil
}

func (m moveFollowers) AutomationsFollow(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) (bool, error) {
	if m.automations == nil {
		return false, nil
	}
	return m.automations.StatusChangeStarts(ctx, tenantID, findings)
}

// ConfirmIsFollowed: either follows when a finding is confirmed.
func (m moveFollowers) ConfirmIsFollowed(ctx context.Context, tenantID shared.ID) (bool, error) {
	if m.tickets != nil {
		if f, err := m.tickets.TicketFollowers(ctx, tenantID); f.Moves || f.GitHub || err != nil {
			return err == nil, err
		}
		if on, err := m.tickets.AnyIssueAt(ctx, tenantID, vulnerability.FindingStatusConfirmed.String()); on || err != nil {
			return on, err
		}
	}
	return m.AutomationsFollow(ctx, tenantID, nil)
}
