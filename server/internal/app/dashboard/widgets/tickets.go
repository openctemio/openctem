package widgets

// Ticket noise (docs/architecture/dashboards.md, "Ticket noise"): how many
// tracker issues the organization's findings and tasks make, per team and
// week; how many findings each issue carries; the issues out of step with
// their findings; and how the findings behind an issue closed. Organization
// dashboards only: an issue carries findings a member may not see. Each
// figure is computed at the snapshot and stored with it like every widget.

import (
	"context"
	"math"
	"sort"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
)

// Reasons and keys of the ticket noise breakdowns (the web translates keys).
const (
	// ReasonNoTickets: no tracker issue in the window, so "0 per week"
	// would read as a quiet month rather than an unused integration.
	ReasonNoTickets = "no_tickets"
	// ReasonTooFewTicketCloses: under MinTicketCloses findings behind an
	// issue closed in the window; a share of a handful reads as a trend.
	ReasonTooFewTicketCloses = "too_few_ticket_closes"
	TicketTeamNone           = "none"

	TicketFindings1     = "1"
	TicketFindings2to4  = "2_4"
	TicketFindings5Plus = "5_plus"

	TicketFindingClosedIssueOpen = "finding_closed_issue_open"
	TicketIssueDoneFindingOpen   = "issue_done_finding_open"

	TicketReopenRate    = "reopen_rate"
	TicketFPRate        = "false_positive_rate"
	TicketDuplicateRate = "duplicate_rate"

	// MinTicketCloses is the fewest closes the outcome shares are shown for.
	MinTicketCloses = 10
	maxTeamRows     = 10
)

// ticketNoise dispatches the ticket noise breakdowns. ok is false for
// another metric.
func (s *Service) ticketNoise(ctx context.Context, v *WidgetValue, m dashboard.Metric, win Window, scope dashboard.ReadScope) (bool, error) {
	switch m.ID {
	case dashboard.MetricTicketsPerTeamWeek, dashboard.MetricTicketsFindingsPerTicket, dashboard.MetricTicketsOutOfStep, dashboard.MetricTicketsOutcomes:
	default:
		return false, nil
	}
	if m.Timed {
		v.Window = &win
	}
	if !orgRead(scope) {
		v.State, v.Reason = StateNotMeasured, ReasonOrganizationOnly
		return true, nil
	}
	if m.ID == dashboard.MetricTicketsPerTeamWeek {
		return true, s.ticketsPerTeamWeek(ctx, v, win, scope)
	}
	c, err := s.facts.TicketNoise(ctx, scope, win.from)
	if err != nil {
		return true, err
	}
	switch m.ID {
	case dashboard.MetricTicketsFindingsPerTicket:
		if c.Tickets == 0 {
			v.State, v.Reason = StateNotMeasured, ReasonNoTickets
			return true, nil
		}
		v.Category = &CategoryValue{Rows: []CategoryRow{
			{Key: TicketFindings1, Value: float64(c.Findings1)},
			{Key: TicketFindings2to4, Value: float64(c.Findings2to4)},
			{Key: TicketFindings5Plus, Value: float64(c.Findings5Plus)},
		}, Total: float64(c.Tickets)}
	case dashboard.MetricTicketsOutOfStep:
		v.Category = &CategoryValue{Rows: []CategoryRow{
			{Key: TicketFindingClosedIssueOpen, Value: float64(c.ClosedFindingOpenIssue)},
			{Key: TicketIssueDoneFindingOpen, Value: float64(c.DoneIssueOpenFinding)},
		}, Total: float64(c.ClosedFindingOpenIssue + c.DoneIssueOpenFinding)}
	case dashboard.MetricTicketsOutcomes:
		if c.Closed < MinTicketCloses {
			v.State, v.Reason = StateNotMeasured, ReasonTooFewTicketCloses
			return true, nil
		}
		n := c.Closed
		v.Category = &CategoryValue{Rows: []CategoryRow{
			{Key: TicketReopenRate, Value: share(c.Reopened, c.Closed), N: &n},
			{Key: TicketFPRate, Value: share(c.FalsePositive, c.Closed), N: &n},
			{Key: TicketDuplicateRate, Value: share(c.Duplicate, c.Closed), N: &n},
		}, Total: share(c.Reopened+c.FalsePositive+c.Duplicate, c.Closed)}
	}
	return true, nil
}

// ticketsPerTeamWeek is the issues created per week of the window, per
// owning team, busiest first; N is the issues in the window.
func (s *Service) ticketsPerTeamWeek(ctx context.Context, v *WidgetValue, win Window, scope dashboard.ReadScope) error {
	rows, err := s.facts.TicketsByTeam(ctx, scope, win.from)
	if err != nil {
		return err
	}
	var total int64
	for _, r := range rows {
		total += r.Tickets
	}
	if total == 0 {
		v.State, v.Reason = StateNotMeasured, ReasonNoTickets
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Tickets != rows[j].Tickets {
			return rows[i].Tickets > rows[j].Tickets
		}
		return rows[i].Name < rows[j].Name
	})
	// The teams past the limit stay as one "other" row, so the rows add up to
	// the total.
	var cut int64
	if len(rows) > maxTeamRows {
		for _, r := range rows[maxTeamRows:] {
			cut += r.Tickets
		}
		rows = rows[:maxTeamRows]
	}
	weeks := perWeek(win)
	out := &CategoryValue{Rows: make([]CategoryRow, 0, len(rows)), Total: weekly(total, weeks)}
	for _, r := range rows {
		n := r.Tickets
		row := CategoryRow{Key: TicketTeamNone, Value: weekly(r.Tickets, weeks), N: &n}
		if r.GroupID != nil {
			row.Key, row.Label = r.GroupID.String(), r.Name
		}
		out.Rows = append(out.Rows, row)
	}
	if cut > 0 {
		out.Rows = append(out.Rows, CategoryRow{Key: dashboard.OtherGroup, Value: weekly(cut, weeks), N: &cut})
	}
	v.Category = out
	return nil
}

// perWeek is the window's length in weeks (at least one).
func perWeek(win Window) float64 {
	days := win.Days
	if days <= 0 {
		days = int(math.Round(win.to.Sub(win.from).Hours() / 24))
	}
	return math.Max(float64(days)/7, 1)
}

// weekly is n per week, to one decimal.
func weekly(n int64, weeks float64) float64 {
	return math.Round(float64(n)*10/weeks) / 10
}
