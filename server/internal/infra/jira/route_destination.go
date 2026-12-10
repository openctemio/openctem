package jira

// Save-time check of a ticket route's destination
// (docs/architecture/ticket-routing.md): the project exists on the
// integration's own site and, when the route names an issue type, the
// project can create it. Jira not answering refuses the save: the
// destination cannot be verified.

import (
	"context"
	"fmt"
	"strings"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

var _ appjira.DestinationChecker = (*IntegrationClientResolver)(nil)

// CheckRouteDestination checks one destination with the integration's own
// credentials. intg was loaded tenant-scoped by the caller. The issue type is
// found by id when one is given, else by name (case-insensitive), among the
// types of that project; the shared issue type check then refuses a
// sub-task type and required fields that neither the built-in create nor a
// published mapping profile of findings fills.
func (r *IntegrationClientResolver) CheckRouteDestination(ctx context.Context, intg *integration.Integration, projectKey string, typ appjira.IssueTypeRef) error {
	c, err := r.buildRawClient(intg)
	if err != nil {
		r.logger.Warn("ticket route check: build client", "integration_id", intg.ID().String(), "error", err)
		return fmt.Errorf("%w: the destination cannot be verified; check the integration's connection", shared.ErrValidation)
	}
	projects, err := c.ListProjects(ctx)
	if err != nil {
		r.logger.Warn("ticket route check: list projects", "integration_id", intg.ID().String(), "error", err)
		return fmt.Errorf("%w: the projects could not be read from Jira; check the connection and try again", shared.ErrValidation)
	}
	found := false
	for _, p := range projects {
		if strings.EqualFold(p.Key, projectKey) {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("%w: project %s does not exist on %q or the integration cannot see it", shared.ErrValidation,
			projectKey, safetext.SingleLine(intg.Name(), 80))
	}
	types, err := c.ListIssueTypes(ctx, projectKey)
	if err != nil {
		r.logger.Warn("ticket route check: list issue types", "integration_id", intg.ID().String(), "error", err)
		return fmt.Errorf("%w: the issue types of project %s could not be read from Jira; check the connection and try again", shared.ErrValidation, projectKey)
	}
	var match *IssueTypeRef
	for i := range types {
		if (typ.ID != "" && types[i].ID == typ.ID) || (typ.ID == "" && strings.EqualFold(strings.TrimSpace(types[i].Name), typ.Name)) {
			match = &types[i]
			break
		}
	}
	if match == nil {
		return fmt.Errorf("%w: project %s has no issue type %q", shared.ErrValidation, projectKey, safetext.SingleLine(typ.Label(), 80))
	}
	return r.checkIssueType(ctx, c, intg, appjira.IssueKindFinding, projectKey, appjira.IssueTypeChoice{ID: match.ID, Name: match.Name}, types)
}
