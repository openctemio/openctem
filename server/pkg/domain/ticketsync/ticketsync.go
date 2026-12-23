// Package ticketsync holds the switches of one ticketing connection
// (docs/specs/jira-changes-without-webhook.md, docs/specs/ticket-sync-switches.md).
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
	// TicketFollowsFinding: a move of a finding moves its ticket. Off stops
	// every such move and its comment, with or without a field mapping.
	TicketFollowsFinding bool
	// TicketFollowsUnmapped: also in projects without a published finding
	// mapping. It counts only while TicketFollowsFinding is on.
	TicketFollowsUnmapped bool
	// CheckResultComments: retest and scan results are posted on the ticket.
	CheckResultComments bool
	UpdatedAt           time.Time
}

// OutboundChange changes what a connection writes to its tickets; a nil
// value stays as it is.
type OutboundChange struct {
	TicketFollowsFinding  *bool
	TicketFollowsUnmapped *bool
	CheckResultComments   *bool
}

// Empty reports whether the change names nothing.
func (c OutboundChange) Empty() bool {
	return c.TicketFollowsFinding == nil && c.TicketFollowsUnmapped == nil && c.CheckResultComments == nil
}

// Repository stores the switches. Each one has its own setter, so two
// screens never overwrite each other's value.
type Repository interface {
	// Get returns the connection's settings; without a stored row, all off.
	Get(ctx context.Context, tenantID, integrationID shared.ID) (Settings, error)
	// SetFindingFollowsTicket stores the switch. Turning it on starts
	// reading from now: changes made while it was off are not taken over.
	SetFindingFollowsTicket(ctx context.Context, tenantID, integrationID shared.ID, on bool, by *shared.ID) error
	// SetOutbound stores what the change names. When TicketFollowsFinding
	// goes on or off and the change does not name TicketFollowsUnmapped, that
	// one goes with it.
	SetOutbound(ctx context.Context, tenantID, integrationID shared.ID, change OutboundChange, by *shared.ID) error
}
