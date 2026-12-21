package widgets

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Ticket noise is read for the organization only, from the read's tenant;
// a personal read is not measured and reads nothing.
func TestTicketNoise_OrganizationOnly(t *testing.T) {
	facts := &ctemFacts{ticketNoise: dashboard.TicketNoiseCounts{Tickets: 5, Findings1: 3, Findings2to4: 1, Findings5Plus: 1}}
	s := NewService(nil, nil, facts, nil)
	fixedNow(s)
	for _, id := range []string{dashboard.MetricTicketsPerTeamWeek, dashboard.MetricTicketsFindingsPerTicket, dashboard.MetricTicketsOutOfStep, dashboard.MetricTicketsOutcomes} {
		v := s.widget(context.Background(), 0, surfaceWidget(id, rangeOf(id), ""), true, restrictedScope())
		if v.State != StateNotMeasured || v.Reason != ReasonOrganizationOnly || v.Category != nil {
			t.Errorf("%s personal: %s %s", id, v.State, v.Reason)
		}
	}
	if len(facts.ticketTenants) != 0 {
		t.Fatalf("a personal read read tickets: %v", facts.ticketTenants)
	}
	scope := orgScope(shared.NewID())
	v := s.widget(context.Background(), 0, surfaceWidget(dashboard.MetricTicketsFindingsPerTicket, "30d", ""), true, scope)
	if v.State != StateReady || v.Category == nil || v.Category.Total != 5 {
		t.Fatalf("org: %s %s %+v", v.State, v.Reason, v.Category)
	}
	r := v.Category.Rows
	if r[0].Key != TicketFindings1 || r[0].Value != 3 || r[1].Value != 1 || r[2].Key != TicketFindings5Plus {
		t.Errorf("rows %+v", r)
	}
	for _, tid := range facts.ticketTenants {
		if tid != scope.TenantID {
			t.Errorf("read tenant %s, want %s", tid, scope.TenantID)
		}
	}
	facts.ticketNoise = dashboard.TicketNoiseCounts{}
	v = s.widget(context.Background(), 0, surfaceWidget(dashboard.MetricTicketsFindingsPerTicket, "30d", ""), true, scope)
	if v.State != StateNotMeasured || v.Reason != ReasonNoTickets {
		t.Errorf("no tickets: %s %s", v.State, v.Reason)
	}
}

func rangeOf(id string) string {
	if id == dashboard.MetricTicketsOutOfStep {
		return ""
	}
	return "30d"
}

// Tickets per team per week: busiest first, issues with no team keyed
// "none", the figure per week of the window (30 days: 4.3 weeks).
func TestTicketsPerTeamWeek(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	facts := &ctemFacts{ticketTeams: []dashboard.TicketTeamRow{
		{GroupID: &a, Name: "Payments", Tickets: 4},
		{Name: "", Tickets: 20},
		{GroupID: &b, Name: "Web", Tickets: 10},
	}}
	s := NewService(nil, nil, facts, nil)
	now := fixedNow(s)
	v := s.widget(context.Background(), 0, surfaceWidget(dashboard.MetricTicketsPerTeamWeek, "30d", ""), true, orgScope(shared.NewID()))
	if v.State != StateReady || v.Category == nil {
		t.Fatalf("%s %s", v.State, v.Reason)
	}
	r := v.Category.Rows
	if len(r) != 3 || r[0].Key != TicketTeamNone || r[0].Value != 4.7 || r[1].Label != "Web" || r[1].Value != 2.3 || r[2].Value != 0.9 || *r[2].N != 4 {
		t.Fatalf("rows %+v", r)
	}
	if v.Category.Total != 7.9 { // 34 issues over 30 days
		t.Errorf("total %v", v.Category.Total)
	}
	if from := time.Date(now.Year(), now.Month(), now.Day()-29, 0, 0, 0, 0, time.UTC); !facts.since.Equal(from) {
		t.Errorf("since %v, want %v", facts.since, from)
	}
	facts.ticketTeams = nil
	v = s.widget(context.Background(), 0, surfaceWidget(dashboard.MetricTicketsPerTeamWeek, "30d", ""), true, orgScope(shared.NewID()))
	if v.State != StateNotMeasured || v.Reason != ReasonNoTickets {
		t.Errorf("none: %s %s", v.State, v.Reason)
	}
}

// Out of step counts now; outcome shares need enough closes.
func TestTicketsOutOfStepAndOutcomes(t *testing.T) {
	facts := &ctemFacts{ticketNoise: dashboard.TicketNoiseCounts{ClosedFindingOpenIssue: 3, DoneIssueOpenFinding: 1,
		Closed: 40, Reopened: 4, FalsePositive: 2, Duplicate: 1}}
	s := NewService(nil, nil, facts, nil)
	fixedNow(s)
	scope := orgScope(shared.NewID())
	v := s.widget(context.Background(), 0, surfaceWidget(dashboard.MetricTicketsOutOfStep, "", ""), true, scope)
	if v.State != StateReady || v.Category.Total != 4 || v.Category.Rows[0].Key != TicketFindingClosedIssueOpen || v.Window != nil {
		t.Fatalf("out of step: %s %+v", v.State, v.Category)
	}
	v = s.widget(context.Background(), 0, surfaceWidget(dashboard.MetricTicketsOutcomes, "90d", ""), true, scope)
	if v.State != StateReady {
		t.Fatalf("outcomes: %s %s", v.State, v.Reason)
	}
	r := v.Category.Rows
	if r[0].Key != TicketReopenRate || r[0].Value != 10 || r[1].Value != 5 || r[2].Value != 2.5 || *r[0].N != 40 {
		t.Errorf("rows %+v", r)
	}
	facts.ticketNoise.Closed = MinTicketCloses - 1
	v = s.widget(context.Background(), 0, surfaceWidget(dashboard.MetricTicketsOutcomes, "90d", ""), true, scope)
	if v.State != StateNotMeasured || v.Reason != ReasonTooFewTicketCloses {
		t.Errorf("few: %s %s", v.State, v.Reason)
	}
	if _, err := dashboard.ParseWidgetSpec("metric", surfaceWidget(dashboard.MetricTicketsOutcomes, "90d", "previous_period").Config); err == nil {
		t.Error("a comparison on the ticket outcomes was accepted")
	}
}
