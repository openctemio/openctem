package jira

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func sastFinding(t *testing.T) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityHigh, "SQL injection")
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle("SQL injection")
	f.SetLocation("src/db.go", 40, 40, 0, 0)
	f.SetDescription("The query is built from user input.")
	return f
}

func TestTicketDescription_DataFlow(t *testing.T) {
	const link = "https://console.example.com/findings/1?org=2"
	s := ticketing.DataFlowSection{Heading: "Data flow", Lines: []string{
		"1. source, src/a.go:3: [~admin] !https://evil.test/p.png! token=abcdef123456", "2. sink, src/db.go:40"},
		Footer: "4 more steps. All steps in OpenCTEM:", Link: link}
	got := ticketDescription(sastFinding(t), s)

	loc, sec, desc := strings.Index(got, "*Location:*"), strings.Index(got, "*Data flow:*\n1. source, src/a.go:3: "), strings.Index(got, "{noformat}")
	if loc < 0 || sec < loc || desc < sec {
		t.Fatalf("the section is not between the location and the description:\n%s", got)
	}
	if !strings.Contains(got, "\n2. sink, src/db.go:40\n4 more steps. All steps in OpenCTEM: "+link+"\n") {
		t.Errorf("steps or link:\n%s", got)
	}
	for _, bad := range []string{"[~admin]", "https://evil.test", "abcdef123456"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q in:\n%s", bad, got)
		}
	}
}

func TestTicketDescription_WithoutDataFlowIsAsBefore(t *testing.T) {
	const before = "*Finding:* SQL injection\n*Severity:* high\n*Status:* new\n*Location:* src/db.go:40\n\n{noformat}\nThe query is built from user input.\n{noformat}"
	if got := ticketDescription(sastFinding(t), ticketing.DataFlowSection{}); got != before {
		t.Fatalf("description:\n%q\nwant:\n%q", got, before)
	}
}

// flowStore holds one flow with two steps for every finding of tenant.
type flowStore struct{ tenant shared.ID }

func (s flowStore) GetDataFlowsWithLocations(_ context.Context, tenantID, findingID shared.ID) ([]*vulnerability.FindingDataFlow, map[string][]*vulnerability.FindingFlowLocation, error) {
	if tenantID != s.tenant {
		return nil, nil, nil
	}
	id := shared.NewID()
	return []*vulnerability.FindingDataFlow{vulnerability.ReconstituteFindingDataFlow(vulnerability.FindingDataFlowData{ID: id, FindingID: findingID})},
		map[string][]*vulnerability.FindingFlowLocation{id.String(): {
			vulnerability.ReconstituteFindingFlowLocation(vulnerability.FindingFlowLocationData{DataFlowID: id, LocationType: "source", FilePath: "src/a.go", StartLine: 3}),
			vulnerability.ReconstituteFindingFlowLocation(vulnerability.FindingFlowLocationData{DataFlowID: id, StepIndex: 1, LocationType: "sink", FilePath: "src/db.go", StartLine: 40}),
		}}, nil
}

func TestCreateTicketFromFinding_SendsTheDataFlow(t *testing.T) {
	f := sastFinding(t)
	client := &stubCreateClient{}
	s := newSync(&stubFindingRepo{finding: f}, client)
	s.SetDataFlows(ticketing.NewDataFlows(flowStore{f.TenantID()}, "https://console.example.com", nil, logger.NewNop()))
	if _, err := s.CreateTicketFromFinding(context.Background(), CreateTicketInput{TenantID: f.TenantID().String(), FindingID: f.ID().String(), ProjectKey: "PROJ"}); err != nil {
		t.Fatal(err)
	}
	if d := client.lastInput.Description; !strings.Contains(d, "*Data flow:*\n1. source, src/a.go:3\n2. sink, src/db.go:40\n") {
		t.Fatalf("description:\n%s", d)
	}
}
