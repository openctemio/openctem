package jira

// Ticket routes (docs/architecture/ticket-routing.md): the organization's
// ordered table across every Jira integration. applyRoute fills a create's
// destination from the first matching route; RouteService edits the table
// and explains which route a finding takes.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketroute"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// SetTicketRoutes wires the organization route table (nil: only the
// per-integration routing applies).
func (s *SyncService) SetTicketRoutes(r ticketroute.Repository) { s.routes = r }

// subjectOf builds what routes match for a finding. The asset is read only
// when a route needs it; a failed read refuses (a missing fact could send a
// finding of a restricted asset to the wrong project). A finding whose
// asset no longer exists has no asset facts.
func (s *SyncService) subjectOf(ctx context.Context, tenantID shared.ID, set ticketroute.Set, f *vulnerability.Finding) (ticketroute.Subject, error) {
	subj := ticketroute.SubjectOf(f)
	if f.AssetID().IsZero() || !set.NeedsAsset(ticketroute.KindFinding) {
		return subj, nil
	}
	facts, err := s.routes.AssetFacts(ctx, tenantID, f.AssetID())
	if err != nil && !errors.Is(err, shared.ErrNotFound) {
		return subj, fmt.Errorf("ticket route asset facts: %w", err)
	}
	subj.Asset = facts
	return subj, nil
}

// applyRoute fills the destination of a finding create from the
// organization's routes, once. With no saved table it changes nothing (the
// integration's own routing applies). With one:
//
//   - a "never" route refuses an automatic create, and a person's create
//     that names no project;
//   - a restricted route refuses a request naming another integration or
//     project;
//   - a request naming neither integration nor project (or only the route's
//     project) gets the route's destination; one naming the route's
//     integration but no project gets its project and issue type; anything
//     else keeps what it named;
//   - a route whose integration was removed refuses (never a fallback).
func (s *SyncService) applyRoute(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, in *CreateTicketInput) error {
	if s.routes == nil || in.routesApplied {
		return nil
	}
	set, err := s.routes.Get(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("ticket routes: %w", err)
	}
	if !set.Saved() {
		return nil
	}
	in.routesApplied = true
	subj, err := s.subjectOf(ctx, tenantID, set, f)
	if err != nil {
		return err
	}
	r, _, ok := set.Match(ticketroute.KindFinding, subj)
	if !ok {
		return nil
	}
	project := strings.TrimSpace(in.ProjectKey)
	named := strings.TrimSpace(in.IntegrationID)
	if r.Mode == ticketroute.ModeNever {
		if in.Route == ticketing.RouteAutomation || project == "" {
			return ticketroute.ErrRouteNever
		}
		return nil
	}
	if r.Destination.IntegrationID == nil {
		return ticketroute.ErrDestinationRemoved
	}
	dst := *r.Destination.IntegrationID
	if r.Restrict {
		if named != "" && !strings.EqualFold(named, dst.String()) {
			return ticketroute.ErrRouteRestricted
		}
		if project != "" && !strings.EqualFold(project, r.Destination.ProjectKey) {
			return ticketroute.ErrRouteRestricted
		}
	}
	sameProject := project == "" || strings.EqualFold(project, r.Destination.ProjectKey)
	switch {
	case named == "" && sameProject:
		// Neither named, or only the route's own project: the route's site.
		in.IntegrationID = dst.String()
		in.ProjectKey = r.Destination.ProjectKey
	case strings.EqualFold(named, dst.String()) && project == "":
		in.ProjectKey = r.Destination.ProjectKey
	default:
		return nil
	}
	in.projectRouted = project == ""
	if strings.TrimSpace(in.IssueType) == "" && in.IssueTypeID == "" {
		in.IssueType, in.IssueTypeID = r.Destination.IssueType, r.Destination.IssueTypeID
	}
	return nil
}

// routeProjects lists the projects the organization's routes send to on
// one integration (for the linking allow-list).
func (s *SyncService) routeProjects(ctx context.Context, tenantID, integrationID shared.ID) ([]string, error) {
	if s.routes == nil {
		return nil, nil
	}
	set, err := s.routes.Get(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range set.Routes {
		if r.Destination.IntegrationID != nil && *r.Destination.IntegrationID == integrationID && r.Destination.ProjectKey != "" {
			out = append(out, r.Destination.ProjectKey)
		}
	}
	return out, nil
}

// IntegrationDirectory reads the tenant's integrations.
type IntegrationDirectory interface {
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*integration.Integration, error)
	ListByProvider(ctx context.Context, tenantID shared.ID, provider integration.Provider) ([]*integration.Integration, error)
}

// DestinationChecker asks the tracker whether a route's destination can take
// a finding's issue, with the integration's own credentials: the project
// exists, the issue type (the route's, else the integration's for that
// project) exists in it and is not a sub-task type, and its required fields
// are filled by the built-in create or a published mapping profile.
type DestinationChecker interface {
	CheckRouteDestination(ctx context.Context, intg *integration.Integration, projectKey string, issueType IssueTypeRef) error
}

// RouteService edits the table and explains a finding's route.
type RouteService struct {
	repo         ticketroute.Repository
	integrations IntegrationDirectory
	checker      DestinationChecker
	sync         *SyncService
}

// NewRouteService builds the service. checker may be nil (tests): then a
// destination is not checked against the tracker.
func NewRouteService(repo ticketroute.Repository, integrations IntegrationDirectory, checker DestinationChecker, sync *SyncService) *RouteService {
	return &RouteService{repo: repo, integrations: integrations, checker: checker, sync: sync}
}

// Table is the table as the editor sees it.
type Table struct {
	ticketroute.Set
	// Imported: never saved; Routes are the integrations' own routing rules,
	// shown as the starting table. Saving it makes it the organization's.
	Imported bool `json:"imported"`
}

// Table returns the saved table, or the integrations' routing as a draft.
func (rs *RouteService) Table(ctx context.Context, tenantID shared.ID) (Table, error) {
	set, err := rs.repo.Get(ctx, tenantID)
	if err != nil {
		return Table{}, err
	}
	if set.Saved() {
		return Table{Set: set}, nil
	}
	imported, err := rs.importLegacy(ctx, tenantID)
	if err != nil {
		return Table{}, err
	}
	set.Routes = imported
	return Table{Set: set, Imported: true}, nil
}

// importLegacy turns every Jira integration's config.ticketing.routing
// into routes, in the order the default integration is picked (its rules
// first). A rule with an asset_group condition never matched (the
// condition was not populated), so it comes in disabled without it.
func (rs *RouteService) importLegacy(ctx context.Context, tenantID shared.ID) ([]ticketroute.Route, error) {
	out := []ticketroute.Route{}
	if rs.integrations == nil {
		return out, nil
	}
	intgs, err := rs.integrations.ListByProvider(ctx, tenantID, integration.ProviderJira)
	if err != nil {
		return nil, fmt.Errorf("list jira integrations: %w", err)
	}
	for _, intg := range intgs {
		id := intg.ID()
		for i, rule := range ParseMappingConfig(intg.Config()).Routing {
			if len(out) == ticketroute.MaxRoutes {
				return out, nil
			}
			r := ticketroute.Route{
				ID:      shared.NewID(),
				Name:    fmt.Sprintf("%s %d", strings.TrimSpace(intg.Name()), i+1),
				Enabled: len(rule.AssetGroup) == 0,
				Kind:    ticketroute.KindFinding,
				Mode:    ticketroute.ModeSuggest,
				Conditions: ticketroute.Conditions{
					Severity: rule.Severity, Tag: rule.Tag, AssetScope: rule.Scope, AssetCriticality: rule.Criticality,
				},
				Destination: ticketroute.Destination{IntegrationID: &id, ProjectKey: strings.ToUpper(rule.ProjectKey), IssueType: rule.IssueType},
			}
			if len([]rune(r.Name)) > ticketroute.MaxNameLength {
				r.Name = string([]rune(r.Name)[:ticketroute.MaxNameLength])
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// Save validates and stores the whole table; before is what it replaced.
func (rs *RouteService) Save(ctx context.Context, tenantID shared.ID, routes []ticketroute.Route, revision int64, by *shared.ID) (before, after ticketroute.Set, err error) {
	routes, err = ticketroute.NormalizeAll(routes)
	if err != nil {
		return before, after, err
	}
	if err := rs.checkDestinations(ctx, tenantID, routes); err != nil {
		return before, after, err
	}
	if before, err = rs.repo.Get(ctx, tenantID); err != nil {
		return before, after, err
	}
	after, err = rs.repo.Replace(ctx, tenantID, routes, revision, by)
	return before, after, err
}

// checkDestinations: every destination is a connected Jira integration of
// the tenant whose project (and issue type, when set) exists. Each distinct
// destination is asked once.
func (rs *RouteService) checkDestinations(ctx context.Context, tenantID shared.ID, routes []ticketroute.Route) error {
	checked := map[string]bool{}
	for i, r := range routes {
		if r.Mode == ticketroute.ModeNever {
			continue
		}
		intg, err := rs.ticketingIntegration(ctx, tenantID, *r.Destination.IntegrationID)
		if err != nil {
			return fmt.Errorf("%w: route %d: the integration is not one of this organization's Jira integrations", shared.ErrValidation, i+1)
		}
		if intg.Status() != integration.StatusConnected {
			return fmt.Errorf("%w: route %d: the integration %q is not connected", shared.ErrValidation, i+1, intg.Name())
		}
		typ := IssueTypeRef{ID: r.Destination.IssueTypeID, Name: r.Destination.IssueType}
		if typ.Name == "" {
			typ = ParseMappingConfig(intg.Config()).IssueTypeFor(IssueKindFinding, r.Destination.ProjectKey)
		}
		key := intg.ID().String() + "\x00" + r.Destination.ProjectKey + "\x00" + typ.ID + "\x00" + strings.ToLower(typ.Name)
		if checked[key] || rs.checker == nil {
			continue
		}
		if err := rs.checker.CheckRouteDestination(ctx, intg, r.Destination.ProjectKey, typ); err != nil {
			return fmt.Errorf("route %d: %w", i+1, err)
		}
		checked[key] = true
	}
	return nil
}

func (rs *RouteService) ticketingIntegration(ctx context.Context, tenantID, id shared.ID) (*integration.Integration, error) {
	if rs.integrations == nil {
		return nil, ErrNotTicketingIntegration
	}
	intg, err := rs.integrations.GetByTenantAndID(ctx, tenantID, id)
	if err != nil || intg == nil || intg.TenantID() != tenantID || intg.Provider() != integration.ProviderJira {
		return nil, ErrNotTicketingIntegration
	}
	return intg, nil
}

// RouteFacts are the facts a finding was matched on (shown by the test).
type RouteFacts struct {
	Severity         string   `json:"severity"`
	PriorityClass    string   `json:"priority_class,omitempty"`
	KEV              bool     `json:"kev"`
	Source           string   `json:"source,omitempty"`
	FindingType      string   `json:"finding_type,omitempty"`
	Tool             string   `json:"tool,omitempty"`
	CWE              []string `json:"cwe,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	AssetType        string   `json:"asset_type,omitempty"`
	AssetScope       string   `json:"asset_scope,omitempty"`
	AssetCriticality string   `json:"asset_criticality,omitempty"`
	AssetGroupIDs    []string `json:"asset_group_ids,omitempty"`
	OwnerGroupIDs    []string `json:"owner_group_ids,omitempty"`
}

// Explanation sources.
const (
	explainRoute   = "route"
	explainLegacy  = "legacy"
	explainDefault = "default"
	explainNone    = "none"
)

// Explanation says where a finding's issue goes and why.
type Explanation struct {
	// Source: "route" (a route matched), "legacy" (no saved table: the
	// default integration's own routing or default project), "default" (no
	// route matched: the default integration's default project) or "none"
	// (nowhere: a person must choose).
	Source string `json:"source"`
	// Position is the 1-based position of the matched route (0: none).
	Position  int              `json:"position,omitempty"`
	RouteID   string           `json:"route_id,omitempty"`
	RouteName string           `json:"route_name,omitempty"`
	Mode      ticketroute.Mode `json:"mode,omitempty"`
	Restrict  bool             `json:"restrict,omitempty"`
	Refusal   string           `json:"refusal,omitempty"` // never, destination_removed
	Dest      *ExplainedDest   `json:"destination,omitempty"`
	Facts     RouteFacts       `json:"facts"`
	Evaluated time.Time        `json:"evaluated_at"`
}

// ExplainedDest is a destination with the integration's name.
type ExplainedDest struct {
	IntegrationID   string `json:"integration_id"`
	IntegrationName string `json:"integration_name"`
	ProjectKey      string `json:"project_key"`
	IssueType       string `json:"issue_type,omitempty"`
}

// Explain tells where the finding's issue would go with the saved table, or
// with draft (validated, not stored) when it is non-nil. The caller has
// checked the person may see the finding.
func (rs *RouteService) Explain(ctx context.Context, tenantID, findingID shared.ID, draft []ticketroute.Route) (Explanation, error) {
	f, err := rs.sync.findingRepo.GetByID(ctx, tenantID, findingID)
	if err != nil {
		return Explanation{}, err
	}
	set, err := rs.repo.Get(ctx, tenantID)
	if err != nil {
		return Explanation{}, err
	}
	if draft != nil {
		routes, err := ticketroute.NormalizeAll(draft)
		if err != nil {
			return Explanation{}, err
		}
		set = ticketroute.Set{Routes: routes, Revision: max(set.Revision, 1)}
	}
	ex := Explanation{Evaluated: time.Now().UTC()}
	subj := ticketroute.SubjectOf(f)
	if set.Saved() {
		// Explain reads every fact (also those no route needs) so the test
		// shows what a condition would see.
		if !f.AssetID().IsZero() {
			facts, err := rs.repo.AssetFacts(ctx, tenantID, f.AssetID())
			if err != nil && !errors.Is(err, shared.ErrNotFound) {
				return Explanation{}, err
			}
			subj.Asset = facts
		}
	}
	ex.Facts = factsOf(subj)
	if !set.Saved() {
		return rs.explainLegacy(ctx, tenantID, f, ex)
	}
	r, pos, ok := set.Match(ticketroute.KindFinding, subj)
	if !ok {
		ex.Source = explainDefault
		return rs.withDefaultProject(ctx, tenantID, ex), nil
	}
	ex.Source, ex.Position, ex.RouteID, ex.RouteName, ex.Mode, ex.Restrict = explainRoute, pos+1, r.ID.String(), r.Name, r.Mode, r.Restrict
	switch {
	case r.Mode == ticketroute.ModeNever:
		ex.Refusal = "never"
	case r.Destination.IntegrationID == nil:
		ex.Refusal = "destination_removed"
	default:
		ex.Dest = rs.dest(ctx, tenantID, *r.Destination.IntegrationID, r.Destination.ProjectKey, r.Destination.IssueType)
	}
	return ex, nil
}

func (rs *RouteService) explainLegacy(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, ex Explanation) (Explanation, error) {
	ex.Source = explainLegacy
	if rs.sync.mappingResolver == nil {
		ex.Source = explainNone
		return ex, nil
	}
	m, err := rs.sync.mappingResolver.ResolveMapping(ctx, tenantID)
	if err != nil {
		if errors.Is(err, ErrNoTicketingIntegration) {
			ex.Source = explainNone
			return ex, nil
		}
		return ex, err
	}
	project, issueType := m.DefaultProjectKey, ""
	if rule, ok := m.RouteFor(rs.sync.routeContext(ctx, tenantID, f)); ok {
		project, issueType = rule.ProjectKey, rule.IssueType
	}
	if project == "" {
		ex.Source = explainNone
		return ex, nil
	}
	return rs.withDefault(ctx, tenantID, ex, project, issueType), nil
}

func (rs *RouteService) withDefaultProject(ctx context.Context, tenantID shared.ID, ex Explanation) Explanation {
	if rs.sync.mappingResolver == nil {
		ex.Source = explainNone
		return ex
	}
	m, err := rs.sync.mappingResolver.ResolveMapping(ctx, tenantID)
	if err != nil || m.DefaultProjectKey == "" {
		ex.Source = explainNone
		return ex
	}
	return rs.withDefault(ctx, tenantID, ex, m.DefaultProjectKey, "")
}

// withDefault names the default integration (the one a create without an
// integration uses).
func (rs *RouteService) withDefault(ctx context.Context, tenantID shared.ID, ex Explanation, project, issueType string) Explanation {
	client, err := rs.sync.resolveClient(ctx, tenantID)
	if err != nil {
		ex.Source = explainNone
		return ex
	}
	ii, ok := client.(IssueIdentifier)
	if !ok {
		ex.Dest = &ExplainedDest{ProjectKey: project, IssueType: issueType}
		return ex
	}
	ex.Dest = rs.dest(ctx, tenantID, ii.IntegrationID(), project, issueType)
	return ex
}

func (rs *RouteService) dest(ctx context.Context, tenantID, integrationID shared.ID, project, issueType string) *ExplainedDest {
	d := &ExplainedDest{IntegrationID: integrationID.String(), ProjectKey: project, IssueType: issueType}
	if rs.integrations != nil {
		if intg, err := rs.integrations.GetByTenantAndID(ctx, tenantID, integrationID); err == nil && intg != nil && intg.TenantID() == tenantID {
			d.IntegrationName = intg.Name()
		}
	}
	return d
}

func factsOf(s ticketroute.Subject) RouteFacts {
	return RouteFacts{
		Severity: s.Severity, PriorityClass: s.PriorityClass, KEV: s.KEV, Source: s.Source, FindingType: s.FindingType,
		Tool: s.Tool, CWE: s.CWE, Tags: s.Tags, AssetType: s.Asset.Type, AssetScope: s.Asset.Scope,
		AssetCriticality: s.Asset.Criticality, AssetGroupIDs: s.Asset.GroupIDs, OwnerGroupIDs: s.Asset.OwnerIDs,
	}
}
