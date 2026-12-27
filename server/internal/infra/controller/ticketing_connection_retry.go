package controller

import (
	"context"
	"time"
)

// connectionRetrier tests due connections again (*integration.IntegrationService).
type connectionRetrier interface {
	RetryTicketingConnections(ctx context.Context, now time.Time) (int, error)
}

// TicketingConnectionRetryController tests a ticketing connection again after
// its service did not answer (docs/specs/jira-connection-test.md). Every
// replica runs it; a claim keeps each connection to one of them.
type TicketingConnectionRetryController struct{ retrier connectionRetrier }

// NewTicketingConnectionRetryController creates the controller.
func NewTicketingConnectionRetryController(r connectionRetrier) *TicketingConnectionRetryController {
	return &TicketingConnectionRetryController{retrier: r}
}

// Name returns the controller name.
func (c *TicketingConnectionRetryController) Name() string { return "ticketing-connection-retry" }

// Interval returns how often due connections are looked for.
func (c *TicketingConnectionRetryController) Interval() time.Duration { return 30 * time.Second }

// ReconcileTimeout leaves room for a batch of sites that do not answer.
func (c *TicketingConnectionRetryController) ReconcileTimeout() time.Duration {
	return 20 * time.Minute
}

// Reconcile tests the due connections.
func (c *TicketingConnectionRetryController) Reconcile(ctx context.Context) (int, error) {
	return c.retrier.RetryTicketingConnections(ctx, time.Now())
}
