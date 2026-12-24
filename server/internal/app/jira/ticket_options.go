package jira

// What a person sees before creating a ticket from a finding
// (docs/specs/ticket-options.md): where the rules send it, the other projects
// tickets go to, and what the tracker would receive. It asks no tracker, and
// it uses the same destination, content rules and mappings as the create.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/ticketpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/ticketroute"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// RefusalDestinationRemoved: the matched route's connection was deleted.
// Every other refusal is the outbound gate's own reason.
const RefusalDestinationRemoved = "destination_removed"

// MappedType is an issue type with a published finding mapping.
type MappedType struct {
	ProjectKey string
	ID         string
	Name       string
}

// TicketField is one field of the ticket as the tracker would show it.
type TicketField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// TicketPreview is what the tracker would receive.
type TicketPreview struct {
	// Level is title_only, summary or full.
	Level  string        `json:"level"`
	Fields []TicketField `json:"fields"`
	// LeftOut names the mapped fields that stay empty for this finding.
	LeftOut []string `json:"left_out,omitempty"`
}

// TicketMappings reads the published finding mappings (implemented by the
// ticket mapping service).
type TicketMappings interface {
	FindingTypes(ctx context.Context, tenantID, integrationID shared.ID) ([]MappedType, error)
	// PreviewFinding renders the mapping a create would use; nil when the
	// create would use the built-in ticket.
	PreviewFinding(ctx context.Context, tenantID, integrationID shared.ID, projectKey, issueType string, findingID shared.ID) (*TicketPreview, error)
}

// TicketDestination is where a ticket goes.
type TicketDestination struct {
	IntegrationID string `json:"integration_id"`
	ProjectKey    string `json:"project_key"`
	IssueTypeID   string `json:"issue_type_id,omitempty"`
	IssueType     string `json:"issue_type"`
}

// TicketType is an issue type offered for a project.
type TicketType struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

// TicketProject is a project tickets go to.
type TicketProject struct {
	IntegrationID   string       `json:"integration_id"`
	IntegrationName string       `json:"integration_name"`
	Site            string       `json:"site"`
	ProjectKey      string       `json:"project_key"`
	Types           []TicketType `json:"types"`
	// Mapped: the project has a published finding mapping.
	Mapped bool `json:"mapped"`
}

// ExistingTicket is a ticket the finding has already.
type ExistingTicket struct {
	Key string `json:"key"`
	URL string `json:"url"`
}

// TicketOptions answers GET /findings/{id}/ticket-options.
type TicketOptions struct {
	// Refusal: the finding may not leave, or its route leads nowhere.
	Refusal string `json:"refusal,omitempty"`
	// CampaignID is the campaign a pentest finding's ticket is created from.
	CampaignID string           `json:"campaign_id,omitempty"`
	Tickets    []ExistingTicket `json:"tickets"`
	Projects   []TicketProject  `json:"projects"`
	// Chosen is where the ticket goes; nil when a person must choose.
	Chosen *TicketDestination `json:"chosen,omitempty"`
	Sends  *TicketPreview     `json:"sends,omitempty"`
	// BelowPolicy: automations would not create this one.
	BelowPolicy bool `json:"below_policy"`
}

// OptionsService builds the options of a finding's ticket.
type OptionsService struct {
	sync         *SyncService
	integrations IntegrationDirectory
	policy       *PolicyGate
	mappings     TicketMappings
}

// NewOptionsService builds the service; policy and mappings may be nil.
func NewOptionsService(sync *SyncService, integrations IntegrationDirectory, policy *PolicyGate, mappings TicketMappings) *OptionsService {
	return &OptionsService{sync: sync, integrations: integrations, policy: policy, mappings: mappings}
}

// errNotATicketDestination: the request named a place no ticket goes to.
var errNotATicketDestination = fmt.Errorf("%w: tickets do not go to this project or issue type", shared.ErrValidation)

// ForFinding returns the options for one finding, with pick (or, when it is
// empty, the destination the rules choose) previewed. The caller has checked
// that the person may see the finding.
func (o *OptionsService) ForFinding(ctx context.Context, tenantID, findingID shared.ID, pick TicketDestination) (TicketOptions, error) {
	out := TicketOptions{Tickets: []ExistingTicket{}, Projects: []TicketProject{}}
	f, err := o.sync.findingRepo.GetByID(ctx, tenantID, findingID)
	if err != nil {
		return out, err
	}
	if out.Tickets, err = o.tickets(ctx, tenantID, f); err != nil {
		return out, err
	}
	if err := o.sync.egress.Check(ctx, tenantID, ticketing.RouteFinding, f); err != nil {
		var refused *ticketing.EgressRefusedError
		if !errors.As(err, &refused) {
			return out, err
		}
		out.Refusal = string(refused.Reason)
		if c := f.PentestCampaignID(); c != nil {
			out.CampaignID = c.String()
		}
		return out, nil
	}
	in := CreateTicketInput{TenantID: tenantID.String(), FindingID: findingID.String()}
	dst, err := o.sync.resolveDestination(ctx, tenantID, f, &in)
	switch {
	case errors.Is(err, ticketroute.ErrDestinationRemoved):
		out.Refusal = RefusalDestinationRemoved
		return out, nil
	case err == nil:
		out.Chosen = &TicketDestination{IntegrationID: dst.integrationID.String(), ProjectKey: strings.ToUpper(dst.projectKey),
			IssueTypeID: dst.issueType.ID, IssueType: dst.issueType.Name}
	case !errors.Is(err, shared.ErrValidation):
		// Validation: no rule and no default project, a never route, or no
		// connected tracker. A person chooses from the list, which may be empty.
		return out, err
	}
	if out.Projects, err = o.projects(ctx, tenantID, f, out.Chosen); err != nil {
		return out, err
	}
	if pick != (TicketDestination{}) {
		if out.Chosen, err = choose(out.Projects, pick); err != nil {
			return out, err
		}
	}
	if out.Chosen == nil {
		return out, nil
	}
	integrationID, err := shared.IDFromString(out.Chosen.IntegrationID)
	if err != nil {
		return out, errNotATicketDestination
	}
	if out.Sends, err = o.preview(ctx, tenantID, integrationID, *out.Chosen, f); err != nil {
		return out, err
	}
	out.BelowPolicy, err = o.belowPolicy(ctx, tenantID, integrationID, f)
	return out, err
}

func (o *OptionsService) tickets(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) ([]ExistingTicket, error) {
	out := []ExistingTicket{}
	if o.sync.links == nil {
		return out, nil
	}
	links, err := o.sync.links.ListForFinding(ctx, tenantID, f.ID())
	if err != nil {
		return out, fmt.Errorf("list the finding's tickets: %w", err)
	}
	for _, l := range links {
		if l.State == ticketlink.StateActive {
			out = append(out, ExistingTicket{Key: l.ExternalKey, URL: l.URL})
		}
	}
	return out, nil
}

// projects lists the projects tickets go to on every connected site, narrowed
// to the route's own when it is restricted. The chosen type is always offered.
func (o *OptionsService) projects(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, chosen *TicketDestination) ([]TicketProject, error) {
	out := []TicketProject{}
	only, err := o.restrictedTo(ctx, tenantID, f)
	if err != nil {
		return out, err
	}
	intgs, err := o.integrations.ListByProvider(ctx, tenantID, integration.ProviderJira)
	if err != nil {
		return out, fmt.Errorf("list jira integrations: %w", err)
	}
	for _, intg := range intgs {
		if intg.Status() != integration.StatusConnected || (only != nil && *only.IntegrationID != intg.ID()) {
			continue
		}
		mapping, err := o.sync.mappingFor(ctx, tenantID, intg.ID())
		if err != nil {
			return out, err
		}
		keys, err := o.sync.allowedProjectsOf(ctx, tenantID, intg.ID(), mapping)
		if err != nil {
			return out, err
		}
		mapped := map[string][]TicketType{}
		if o.mappings != nil {
			types, err := o.mappings.FindingTypes(ctx, tenantID, intg.ID())
			if err != nil {
				return out, err
			}
			for _, t := range types {
				k := strings.ToUpper(t.ProjectKey)
				mapped[k] = append(mapped[k], TicketType{ID: t.ID, Name: t.Name})
			}
		}
		for key := range keys {
			if only != nil && !strings.EqualFold(only.ProjectKey, key) {
				continue
			}
			p := TicketProject{IntegrationID: intg.ID().String(), IntegrationName: intg.Name(), Site: mapping.SiteURL,
				ProjectKey: key, Types: mapped[key], Mapped: len(mapped[key]) > 0}
			if !p.Mapped {
				t := mapping.IssueTypeFor(IssueKindFinding, key)
				p.Types = []TicketType{{ID: t.ID, Name: t.Label()}}
			}
			if chosen != nil && chosen.IntegrationID == p.IntegrationID && chosen.ProjectKey == key {
				if t, ok := typeOf(p.Types, chosen.IssueTypeID, chosen.IssueType); ok {
					chosen.IssueTypeID, chosen.IssueType = t.ID, t.Name
				} else {
					p.Types = append(p.Types, TicketType{ID: chosen.IssueTypeID, Name: chosen.IssueType})
				}
			}
			slices.SortFunc(p.Types, func(a, b TicketType) int { return strings.Compare(a.Name, b.Name) })
			out = append(out, p)
		}
	}
	slices.SortStableFunc(out, func(a, b TicketProject) int {
		if c := strings.Compare(a.IntegrationName, b.IntegrationName); c != 0 {
			return c
		}
		return strings.Compare(a.ProjectKey, b.ProjectKey)
	})
	return out, nil
}

// restrictedTo is the destination of a restricted route that matches the
// finding, nil when nothing narrows the choice.
func (o *OptionsService) restrictedTo(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) (*ticketroute.Destination, error) {
	if o.sync.routes == nil {
		return nil, nil
	}
	set, err := o.sync.routes.Get(ctx, tenantID)
	if err != nil || !set.Saved() {
		return nil, err
	}
	subj, err := o.sync.subjectOf(ctx, tenantID, set, f)
	if err != nil {
		return nil, err
	}
	r, _, ok := set.Match(ticketroute.KindFinding, subj)
	if !ok || !r.Restrict || r.Mode == ticketroute.ModeNever || r.Destination.IntegrationID == nil {
		return nil, nil
	}
	return &r.Destination, nil
}

func typeOf(types []TicketType, id, name string) (TicketType, bool) {
	for _, t := range types {
		if (id != "" && t.ID == id) || (name != "" && strings.EqualFold(t.Name, name)) {
			return t, true
		}
	}
	return TicketType{}, false
}

// choose checks a named destination against the offered ones; without an
// issue type it takes the project's first.
func choose(projects []TicketProject, pick TicketDestination) (*TicketDestination, error) {
	for _, p := range projects {
		if !strings.EqualFold(p.IntegrationID, pick.IntegrationID) || !strings.EqualFold(p.ProjectKey, pick.ProjectKey) {
			continue
		}
		t := p.Types[0]
		if pick.IssueTypeID != "" || pick.IssueType != "" {
			var ok bool
			if t, ok = typeOf(p.Types, pick.IssueTypeID, pick.IssueType); !ok {
				return nil, errNotATicketDestination
			}
		}
		return &TicketDestination{IntegrationID: p.IntegrationID, ProjectKey: p.ProjectKey, IssueTypeID: t.ID, IssueType: t.Name}, nil
	}
	return nil, errNotATicketDestination
}

func (o *OptionsService) preview(ctx context.Context, tenantID, integrationID shared.ID, dst TicketDestination, f *vulnerability.Finding) (*TicketPreview, error) {
	if o.mappings != nil {
		p, err := o.mappings.PreviewFinding(ctx, tenantID, integrationID, dst.ProjectKey,
			IssueTypeRef{ID: dst.IssueTypeID, Name: dst.IssueType}.Lookup(), f.ID())
		if err != nil || p != nil {
			return p, err
		}
	}
	// The built-in ticket, the same text the create sends without its markup.
	mapping, err := o.sync.mappingFor(ctx, tenantID, integrationID)
	if err != nil {
		return nil, err
	}
	plain := strings.NewReplacer("{noformat}", "", "*", "").Replace(ticketDescription(f, ticketing.DataFlowSection{}))
	return &TicketPreview{Level: string(ticketmap.MinFull), Fields: []TicketField{
		{Name: "Summary", Value: ticketSummary(f, o.sync.findingAssetName(ctx, tenantID, f))},
		{Name: "Description", Value: PreviewText(plain)},
		{Name: "Priority", Value: mapping.PriorityForFinding(string(f.Severity()), findingClass(f))},
		{Name: "Labels", Value: strings.Join(findingLabels(f), ", ")},
	}}, nil
}

// maxPreviewRunes bounds one previewed value.
const maxPreviewRunes = 500

// PreviewText is a value as the preview shows it: one line, bounded.
func PreviewText(s string) string { return safetext.SingleLine(s, maxPreviewRunes) }

func (o *OptionsService) belowPolicy(ctx context.Context, tenantID, integrationID shared.ID, f *vulnerability.Finding) (bool, error) {
	if o.policy == nil {
		return false, nil
	}
	p, err := o.policy.repo.Get(ctx, tenantID, integrationID)
	if err != nil {
		return false, err
	}
	return p.Evaluate(ticketpolicy.SignalsOf(f)).Reason == ticketpolicy.ReasonBelowThreshold, nil
}
