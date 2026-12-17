package rulesuggest

// Suggestions for ticket field mappings
// (server/docs/architecture/rule-suggestions.md): the Jira projects the
// organization already sends tickets to (an integration's default project and
// its routing rules) that have no field mapping yet.

import (
	"context"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// KindTicketMapping is the ticket field mappings.
const KindTicketMapping Kind = "ticket-mapping"

// TicketingIntegration is one Jira integration of the organization and its
// configuration.
type TicketingIntegration struct {
	ID     string
	Name   string
	Config map[string]any
}

// TicketingStore reads the organization's Jira integrations and the
// destinations that have a finding field mapping.
type TicketingStore interface {
	JiraIntegrations(ctx context.Context, tenantID shared.ID, limit int) ([]TicketingIntegration, error)
	// MappedFindingProjects returns "<integration id>/<PROJECT KEY>" of every
	// finding field mapping.
	MappedFindingProjects(ctx context.Context, tenantID shared.ID) (map[string]bool, error)
}

// SetTicketingKinds wires the ticket mapping kind; a nil reader answers with
// an error.
func (s *Service) SetTicketingKinds(store TicketingStore) { s.ticketing = store }

// TicketMappingDraft is the new-mapping form; the person picks the issue
// type.
type TicketMappingDraft struct {
	IntegrationID string `json:"integration_id"`
	Kind          string `json:"kind" enums:"finding"`
	ProjectKey    string `json:"project_key"`
}

func (s *Service) ticketMapping(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.ticketing == nil {
		return nil, errKindNotWired
	}
	// Configuration only (no finding data): read whatever the caller's data
	// scope, like the integration settings themselves.
	integrations, err := s.ticketing.JiraIntegrations(ctx, tenantID, 50)
	if err != nil {
		return nil, err
	}
	mapped, err := s.ticketing.MappedFindingProjects(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var out []Suggestion
	seen := map[string]bool{}
	add := func(in TicketingIntegration, key, text string) {
		key = strings.ToUpper(strings.TrimSpace(key))
		id := in.ID + "/" + key
		if key == "" || mapped[id] || seen[id] || !projectKeyPattern(key) {
			return
		}
		seen[id] = true
		out = append(out, Suggestion{ID: "data.project." + id, Source: SourceData, Text: text,
			Params: map[string]string{"project": key, "integration": in.Name},
			Rule:   TicketMappingDraft{IntegrationID: in.ID, Kind: "finding", ProjectKey: key}})
	}
	for _, in := range integrations {
		cfg := jira.ParseMappingConfig(in.Config)
		add(in, cfg.DefaultProjectKey, "ticketMapping.defaultProject")
		for _, r := range cfg.Routing {
			add(in, r.ProjectKey, "ticketMapping.routedProject")
		}
	}
	return out, nil
}

// projectKeyPattern: a Jira project key (letters first, then letters,
// digits or underscores, at most 32).
func projectKeyPattern(k string) bool {
	if k == "" || len(k) > 32 || k[0] < 'A' || k[0] > 'Z' {
		return false
	}
	for _, r := range k {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}
