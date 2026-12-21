package controller

// The daily check of linked tracker issues (docs/architecture/ticketing-integration.md,
// "Deleted issues").

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ticketDriftLinks lists links due for the check and records each check.
type ticketDriftLinks interface {
	LinksForDriftCheck(ctx context.Context, before time.Time, limit int) ([]*ticketlink.Link, error)
	MarkDriftChecked(ctx context.Context, tenantID shared.ID, ids []shared.ID, at time.Time) error
}

// ticketIssueChecker checks one integration's links (*jira.SyncService).
type ticketIssueChecker interface {
	CheckLinkedIssues(ctx context.Context, tenantID, integrationID shared.ID, links []*ticketlink.Link, rec jira.DriftLinks) (int, error)
}

// Bounds of one pass: each link is read from the tracker once a day at most,
// and one pass makes at most TicketIssueCheckBatch tracker reads (the rate
// limit is shared with every other call of the integration).
const (
	TicketIssueCheckBatch = 200
	ticketIssueCheckAge   = 24 * time.Hour
)

// TicketIssueCheckController confirms once a day that each active link's
// tracker issue still exists. A deleted issue moves its links to deleted and
// tells the finding's people; the finding stays open (jira.CheckLinkedIssues).
type TicketIssueCheckController struct {
	links    ticketDriftLinks
	checker  ticketIssueChecker
	interval time.Duration
	logger   *logger.Logger
}

// NewTicketIssueCheckController creates the controller. A non-positive
// interval falls back to one hour.
func NewTicketIssueCheckController(links ticketDriftLinks, checker ticketIssueChecker, interval time.Duration, log *logger.Logger) *TicketIssueCheckController {
	if interval <= 0 {
		interval = time.Hour
	}
	return &TicketIssueCheckController{links: links, checker: checker, interval: interval, logger: log}
}

// Name returns the controller name.
func (c *TicketIssueCheckController) Name() string { return "ticket-issue-check" }

// Exclusive: one API replica at a time, so an issue is read once per pass.
func (c *TicketIssueCheckController) Exclusive() bool { return true }

// Interval returns how often the pass runs.
func (c *TicketIssueCheckController) Interval() time.Duration { return c.interval }

type ticketIntegrationKey struct{ tenant, integration shared.ID }

// Reconcile checks the links due, grouped by tenant and integration; each
// group is checked with its own tenant's integration only.
func (c *TicketIssueCheckController) Reconcile(ctx context.Context) (int, error) {
	links, err := c.links.LinksForDriftCheck(ctx, time.Now().Add(-ticketIssueCheckAge), TicketIssueCheckBatch)
	if err != nil {
		return 0, err
	}
	groups := map[ticketIntegrationKey][]*ticketlink.Link{}
	order := make([]ticketIntegrationKey, 0)
	for _, l := range links {
		k := ticketIntegrationKey{l.TenantID, l.IntegrationID}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], l)
	}
	deleted := 0
	for _, k := range order {
		if ctx.Err() != nil {
			break
		}
		n, cerr := c.checker.CheckLinkedIssues(ctx, k.tenant, k.integration, groups[k], c.links)
		deleted += n
		if cerr != nil && !errors.Is(cerr, jira.ErrDriftSuspect) {
			c.logger.Warn("ticket issue check failed for an integration", "tenant_id", k.tenant.String(),
				"integration_id", k.integration.String(), "error", cerr)
		}
	}
	// A stop (shutdown) ends the pass early; the rest is checked next time.
	return deleted, ctx.Err()
}
