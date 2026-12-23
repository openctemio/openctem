// Package ticketsync holds the switches of one ticketing connection
// (docs/specs/jira-changes-without-webhook.md).
package ticketsync

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Settings are the switches of one connection. The zero value is the state
// of a connection nobody has set: everything off.
type Settings struct {
	TenantID      shared.ID
	IntegrationID shared.ID
	// FindingFollowsTicket: a move of a linked ticket reaches its findings,
	// by webhook or by asking the tracker.
	FindingFollowsTicket bool
	UpdatedAt            time.Time
}

// Repository stores the switches. Each one has its own setter, so two
// screens never overwrite each other's value.
type Repository interface {
	// Get returns the connection's settings; without a stored row, all off.
	Get(ctx context.Context, tenantID, integrationID shared.ID) (Settings, error)
	// SetFindingFollowsTicket stores the switch. Turning it on starts
	// reading from now: changes made while it was off are not taken over.
	SetFindingFollowsTicket(ctx context.Context, tenantID, integrationID shared.ID, on bool, by *shared.ID) error
}
