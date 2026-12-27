package jira

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The built-in ticket (no field mapping) fills Priority from the priority
// class, P0 to P3, unless the organization edited its severity table: values
// it chose stay. It is written when the ticket is created.

func TestPriorityForFinding_DefaultTableUsesTheClass(t *testing.T) {
	m := DefaultMappingConfig()
	for _, c := range []struct{ severity, class, want string }{
		{"low", "P0", "Highest"}, {"critical", "P1", "High"}, {"critical", "P2", "Medium"},
		{"critical", "P3", "Low"},
		// No class yet: the severity table, as before.
		{"critical", "", "Highest"}, {"low", "", "Low"},
		// A value that is not a class is no class.
		{"high", "P9", "High"},
	} {
		if got := m.PriorityForFinding(c.severity, c.class); got != c.want {
			t.Errorf("PriorityForFinding(%q, %q) = %q, want %q", c.severity, c.class, got, c.want)
		}
	}
}

func TestPriorityForFinding_AnEditedSeverityTableKeepsItsValues(t *testing.T) {
	m := ParseMappingConfig(map[string]any{"ticketing": map[string]any{
		"severity_to_priority": map[string]any{"critical": "P1", "high": "P2"},
	}})
	if got := m.PriorityForFinding("critical", "P3"); got != "P1" {
		t.Errorf("edited table: got %q, want the organization's P1", got)
	}
	// An edited default priority is an edit too.
	m = ParseMappingConfig(map[string]any{"ticketing": map[string]any{"default_priority": "P3"}})
	if got := m.PriorityForFinding("high", "P0"); got != "High" {
		t.Errorf("edited default: got %q, want the severity table's High", got)
	}
}

func TestPriorityForFinding_ATableEqualToTheDefaultCountsAsNotEdited(t *testing.T) {
	m := ParseMappingConfig(map[string]any{"ticketing": map[string]any{
		"severity_to_priority": map[string]any{
			"critical": "Highest", "HIGH": "High", "medium": "Medium", "low": "Low", "info": "Lowest",
		},
		"default_priority": "Medium",
	}})
	if got := m.PriorityForFinding("low", "P0"); got != "Highest" {
		t.Errorf("a stored table equal to the default is not an edit: got %q, want Highest", got)
	}
}

func classedFinding(t *testing.T, class string) *vulnerability.Finding {
	t.Helper()
	f := buildFinding(t)
	if class != "" {
		pc, err := vulnerability.ParsePriorityClass(class)
		if err != nil {
			t.Fatal(err)
		}
		f.SetPriorityClassification(pc, "test")
	}
	return f
}

func TestCreateTicket_BuiltInPriorityFollowsTheClass(t *testing.T) {
	// High severity, class P0: the default table sends Highest, not High.
	c := &refusingClient{linkClient: linkClient{intg: shared.NewID()}}
	s := newSync(&stubFindingRepo{finding: classedFinding(t, "P0")}, c)
	s.SetMappingResolver(stubMappingResolver{mapping: ownerMapping()})
	in := CreateTicketInput{TenantID: shared.NewID().String(), FindingID: shared.NewID().String()}
	if _, err := s.CreateTicketFromFinding(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if c.lastInput.Priority != "Highest" {
		t.Errorf("class P0 sent %q, want Highest", c.lastInput.Priority)
	}

	// An organization's own severity table is kept.
	own := ownerMapping()
	own.SeverityToPriority["high"] = "P2"
	s = newSync(&stubFindingRepo{finding: classedFinding(t, "P0")}, c)
	s.SetMappingResolver(stubMappingResolver{mapping: own})
	if _, err := s.CreateTicketFromFinding(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if c.lastInput.Priority != "P2" {
		t.Errorf("edited table sent %q, want the organization's P2", c.lastInput.Priority)
	}
}

// Priority is a required field of the project and the finding has no class
// yet: Jira refuses, the error names the field, and the retry works once the
// class exists.
func TestCreateTicket_RequiredPriorityRefusalNamesTheFieldAndTheRetryWorks(t *testing.T) {
	c := &refusingClient{linkClient: linkClient{intg: shared.NewID()}, err: NewFieldRejectedError([]string{"priority"})}
	f := classedFinding(t, "")
	s := newSync(&stubFindingRepo{finding: f}, c)
	s.SetMappingResolver(stubMappingResolver{mapping: ownerMapping()})
	in := CreateTicketInput{TenantID: shared.NewID().String(), FindingID: shared.NewID().String()}

	_, err := s.CreateTicketFromFinding(context.Background(), in)
	if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "priority") {
		t.Fatalf("the refusal must name the field, got %v", err)
	}

	c.err = nil
	pc, _ := vulnerability.ParsePriorityClass("P1")
	f.SetPriorityClassification(pc, "test")
	if _, err := s.CreateTicketFromFinding(context.Background(), in); err != nil {
		t.Fatalf("the retry after the class arrived: %v", err)
	}
}
