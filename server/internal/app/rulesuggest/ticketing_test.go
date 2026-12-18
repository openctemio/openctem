package rulesuggest

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeTicketing struct {
	ins    []TicketingIntegration
	mapped map[string]bool
}

func (f *fakeTicketing) JiraIntegrations(context.Context, shared.ID, int) ([]TicketingIntegration, error) {
	return f.ins, nil
}

func (f *fakeTicketing) MappedFindingProjects(context.Context, shared.ID) (map[string]bool, error) {
	return f.mapped, nil
}

func TestTicketMapping_ProjectsInUseWithoutMapping(t *testing.T) {
	f := &fakeTicketing{
		ins: []TicketingIntegration{{ID: "i1", Name: "Jira", Config: map[string]any{"ticketing": map[string]any{
			"project_key": "sec",
			"routing": []any{
				map[string]any{"project_key": "PAY", "match": map[string]any{"severity": "critical"}},
				map[string]any{"project_key": "SEC"},
				map[string]any{"project_key": "bad key!"},
				map[string]any{"project_key": "OPS"},
			},
		}}}},
		mapped: map[string]bool{"i1/OPS": true},
	}
	svc := NewService(&fakeStore{}, &fakeSettings{}, &fakeGroupRules{})
	svc.SetTicketingKinds(f)
	res, err := svc.Suggest(context.Background(), shared.NewID(), Request{Kind: KindTicketMapping})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ids(res), ","); got != "data.project.i1/SEC,data.project.i1/PAY" {
		t.Fatalf("got %s", got)
	}
	d := res.Suggestions[0].Rule.(TicketMappingDraft)
	if d.IntegrationID != "i1" || d.Kind != "finding" || d.ProjectKey != "SEC" || res.Suggestions[0].Tighten {
		t.Fatalf("draft: %+v", d)
	}
	if res.Suggestions[0].Text != "ticketMapping.defaultProject" || res.Suggestions[1].Text != "ticketMapping.routedProject" {
		t.Fatalf("texts: %+v", res.Suggestions)
	}
}
