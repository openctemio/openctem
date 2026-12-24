package ticketing

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Several findings can share one ticket (docs/specs/shared-ticket.md). What one
// of them says about its own work must not close the work of the others.

// MaxTicketFindings bounds how many findings of one ticket are read before it
// moves. A ticket with more stays where it is.
const MaxTicketFindings = 500

// SharedTicket is what the findings of one ticket say together.
type SharedTicket struct {
	// Held: another finding still needs the ticket, so it does not move.
	Held bool
	// Lead is the finding whose state the ticket shows when it moves.
	Lead *vulnerability.Finding
}

// EndsWork reports whether a finding in this status no longer asks for work: it
// is closed, or a fix is claimed.
func EndsWork(st vulnerability.FindingStatus) bool {
	return st.IsClosed() || st == vulnerability.FindingStatusFixApplied
}

// Judge decides for a finding that ended its work and the others on its ticket.
// Every other finding counts, also one that the person who acted cannot see. A
// claimed fix that waits for its check comes first, then a fix, then the
// finding's own verdict.
func Judge(f *vulnerability.Finding, others []*vulnerability.Finding) SharedTicket {
	out := SharedTicket{Lead: f}
	for _, o := range others {
		if o.ID() == f.ID() {
			continue
		}
		if !EndsWork(o.Status()) {
			return SharedTicket{Held: true, Lead: f}
		}
		if leadRank(o) > leadRank(out.Lead) {
			out.Lead = o
		}
	}
	return out
}

func leadRank(f *vulnerability.Finding) int {
	switch f.Status() {
	case vulnerability.FindingStatusFixApplied:
		return 2
	case vulnerability.FindingStatusResolved:
		switch f.ClosureReason() {
		case vulnerability.ClosureReasonFixed, vulnerability.ClosureReasonMitigated:
			return 1
		}
	}
	return 0
}

// TicketFindingLister lists the findings that carry a ticket's address.
type TicketFindingLister interface {
	ListIDsByWorkItemURI(ctx context.Context, tenantID shared.ID, uri string, limit int) ([]shared.ID, error)
}

// JudgeTicket reads the findings listed on a ticket and judges them. held is
// true without reading them when there are too many. It fails closed: when any
// finding cannot be read the ticket does not move, and the job tries again.
func JudgeTicket(ctx context.Context, r FindingsByID, tenantID shared.ID, f *vulnerability.Finding, ids []shared.ID) (SharedTicket, error) {
	// A finding is often listed twice, by address and by link record.
	seen := make(map[shared.ID]bool, len(ids))
	rest := make([]shared.ID, 0, len(ids))
	for _, id := range ids {
		if !seen[id] && id != f.ID() {
			rest = append(rest, id)
		}
		seen[id] = true
	}
	if len(seen) >= MaxTicketFindings {
		return SharedTicket{Held: true, Lead: f}, nil
	}
	others, err := LoadFindings(ctx, r, tenantID, rest)
	if err != nil {
		return SharedTicket{}, fmt.Errorf("read the ticket's other findings: %w", err)
	}
	return Judge(f, others), nil
}
