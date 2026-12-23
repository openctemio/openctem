package jira

// The create policy on the automatic GitHub issue path
// (docs/architecture/ticket-create-policy.md, "Where it applies"): the same
// threshold, create-from status and daily cap as a Jira integration, read from the GitHub
// integration the issue is filed through.

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketpolicy"
)

// GitHubIssueCreator is *ticketing.GitHubTicketService.
type GitHubIssueCreator interface {
	IntegrationID(ctx context.Context, tenantID shared.ID) (shared.ID, error)
	CreateTicketFromFinding(ctx context.Context, in ticketing.GitHubTicketInput) (*ticketing.TicketInfo, error)
}

// AutoCreateGitHub is a workflow's GitHub create_ticket action behind the
// GitHub integration's policy and daily cap. A finding below the policy or
// over the cap, or not yet at the policy's create-from status
// (waiting_status), is held (held non-nil, err nil) and nothing is sent, no
// slot reserved. The hold is not stored: the release job files Jira issues only, and the repository
// lives in the workflow step, so the next workflow run decides again.
func (g *PolicyGate) AutoCreateGitHub(ctx context.Context, gh GitHubIssueCreator, in ticketing.GitHubTicketInput) (*ticketing.TicketInfo, *ticketpolicy.Hold, error) {
	in.Route = ticketing.RouteAutomation
	tenantID, err := shared.IDFromString(in.TenantID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	findingID, err := shared.IDFromString(in.FindingID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid finding ID", shared.ErrValidation)
	}
	integrationID, err := gh.IntegrationID(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	f, err := g.sync.findingRepo.GetByID(ctx, tenantID, findingID)
	if err != nil {
		return nil, nil, fmt.Errorf("get finding: %w", err)
	}
	unlock, err := g.repo.LockFinding(ctx, tenantID, integrationID, f.ID())
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	p, err := g.repo.Get(ctx, tenantID, integrationID)
	if err != nil {
		return nil, nil, err
	}
	hold := ticketpolicy.Hold{TenantID: tenantID, IntegrationID: integrationID, FindingID: f.ID()}
	if v := p.Evaluate(ticketpolicy.SignalsOf(f)); !v.Pass {
		hold.Reason, hold.Detail = p.HoldFor(v)
		return nil, &hold, nil
	}
	reserved, err := g.repo.Reserve(ctx, tenantID, integrationID, p.DailyCap)
	if err != nil {
		return nil, nil, err
	}
	if !reserved {
		hold.Reason = ticketpolicy.ReasonDailyCap
		return nil, &hold, nil
	}
	info, err := gh.CreateTicketFromFinding(ctx, in)
	if err != nil {
		g.release(ctx, tenantID, integrationID)
		return nil, nil, err
	}
	return info, nil, nil
}
