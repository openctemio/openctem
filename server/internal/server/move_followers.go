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
	tickets *postgres.TicketingSyncSettingsRepository
	// tasksOff: the organization has no remediation tasks, so nothing is
	// pushed for them.
	tasksOff    func(ctx context.Context, tenantID shared.ID) bool
	automations *automation.WorkflowEventDispatcher
}

var _ finding.MoveFollowers = moveFollowers{}

// TicketsFollow decides for each linked provider: a GitHub issue is opened or
// closed with its finding, any other ticket moves only where a connection is
// set to, and gets a comment with the result of a check where one is set to.
// A finding can be linked to both kinds. The ticket of its remediation task is
// told the state of the task, whatever the connection is set to.
func (m moveFollowers) TicketsFollow(ctx context.Context, tenantID shared.ID, moved, checked []*vulnerability.Finding) (bool, error) {
	if m.tickets == nil {
		return false, nil
	}
	f, err := m.tickets.TicketFollowers(ctx, tenantID)
	if err != nil {
		return false, err
	}
	linked := func(links func([]string) bool) func(*vulnerability.Finding) bool {
		return func(v *vulnerability.Finding) bool { return links(v.WorkItemURIs()) }
	}
	if f.GitHub && slices.ContainsFunc(moved, linked(ticketing.LinksGitHubIssue)) ||
		f.Moves && slices.ContainsFunc(moved, linked(ticketing.LinksOtherTicket)) ||
		f.Comments && slices.ContainsFunc(checked, linked(ticketing.LinksOtherTicket)) {
		return true, nil
	}
	if len(moved) == 0 || m.tasksOff != nil && m.tasksOff(ctx, tenantID) {
		return false, nil
	}
	ids := make([]shared.ID, len(moved))
	for i, v := range moved {
		ids[i] = v.ID()
	}
	return m.tickets.AnyTaskTicketOf(ctx, tenantID, ids)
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
