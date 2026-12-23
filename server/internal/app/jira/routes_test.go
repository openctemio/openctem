package jira

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketroute"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// memRoutes is an in-memory route table of one tenant.
type memRoutes struct {
	tenant   shared.ID
	set      ticketroute.Set
	facts    map[shared.ID]ticketroute.AssetFacts
	getErr   error
	factsErr error
	getCalls int
}

func (m *memRoutes) Get(_ context.Context, tenantID shared.ID) (ticketroute.Set, error) {
	m.getCalls++
	if m.getErr != nil {
		return ticketroute.Set{}, m.getErr
	}
	if tenantID != m.tenant {
		return ticketroute.Set{}, nil
	}
	return m.set, nil
}

func (m *memRoutes) Replace(_ context.Context, tenantID shared.ID, routes []ticketroute.Route, expected int64, _ *shared.ID) (ticketroute.Set, error) {
	if tenantID != m.tenant || expected != m.set.Revision {
		return ticketroute.Set{}, ticketroute.ErrRevisionConflict
	}
	m.set = ticketroute.Set{Routes: routes, Revision: m.set.Revision + 1}
	return m.set, nil
}

func (m *memRoutes) AssetFacts(_ context.Context, tenantID, assetID shared.ID) (ticketroute.AssetFacts, error) {
	if m.factsErr != nil {
		return ticketroute.AssetFacts{}, m.factsErr
	}
	f, ok := m.facts[assetID]
	if !ok || tenantID != m.tenant {
		return ticketroute.AssetFacts{}, shared.ErrNotFound
	}
	return f, nil
}

func saved(routes ...ticketroute.Route) ticketroute.Set {
	return ticketroute.Set{Routes: routes, Revision: 1}
}

func toRoute(name string, c ticketroute.Conditions, intg shared.ID, project string) ticketroute.Route {
	return ticketroute.Route{
		ID: shared.NewID(), Name: name, Enabled: true, Kind: ticketroute.KindFinding, Mode: ticketroute.ModeSuggest,
		Conditions: c, Destination: ticketroute.Destination{IntegrationID: &intg, ProjectKey: project},
	}
}

type routeHarness struct {
	tenant shared.ID
	a, b   *siteClient
	routes *memRoutes
	svc    *SyncService
	repo   *stubFindingRepo
}

func newRouteHarness(t *testing.T, tags ...string) *routeHarness {
	t.Helper()
	tenant := shared.NewID()
	res, a, b := newTwoSites(tenant)
	f := buildFinding(t)
	f.SetTags(tags)
	repo := &stubFindingRepo{finding: f}
	s := NewSyncService(repo, nil, logger.NewNop())
	s.SetClientResolver(res)
	s.SetMappingResolver(res)
	s.SetEgressGate(ticketing.NewEgressGate(nil, nil))
	routes := &memRoutes{tenant: tenant, facts: map[shared.ID]ticketroute.AssetFacts{}}
	s.SetTicketRoutes(routes)
	return &routeHarness{tenant: tenant, a: a, b: b, routes: routes, svc: s, repo: repo}
}

func (h *routeHarness) create(in CreateTicketInput) (*TicketInfo, error) {
	in.TenantID, in.FindingID = h.tenant.String(), h.repo.finding.ID().String()
	return h.svc.CreateTicketFromFinding(context.Background(), in)
}

// Never saved: the default integration and its default project, exactly as
// before routes existed.
func TestRoutes_NotSavedKeepsDefault(t *testing.T) {
	h := newRouteHarness(t, "pci")
	if _, err := h.create(CreateTicketInput{}); err != nil {
		t.Fatal(err)
	}
	if h.a.calls != 1 || h.b.calls != 0 || h.a.lastInput.ProjectKey != "SEC" {
		t.Fatalf("A calls %d B calls %d project %q; want A/SEC", h.a.calls, h.b.calls, h.a.lastInput.ProjectKey)
	}
}

// A matching route sends the issue to another site, project and type.
func TestRoutes_MatchPicksSiteProjectAndType(t *testing.T) {
	h := newRouteHarness(t, "pci")
	r := toRoute("pci", ticketroute.Conditions{Tag: []string{"PCI"}}, h.b.intg, "PCI")
	r.Destination.IssueType, r.Destination.IssueTypeID = "Security Bug", "10077"
	h.routes.set = saved(toRoute("sast", ticketroute.Conditions{Source: []string{"sast"}}, h.a.intg, "DEV"), r)
	if _, err := h.create(CreateTicketInput{}); err != nil {
		t.Fatal(err)
	}
	if h.b.calls != 1 || h.a.calls != 0 {
		t.Fatalf("A calls %d, B calls %d; want B", h.a.calls, h.b.calls)
	}
	if got := h.b.lastInput; got.ProjectKey != "PCI" || got.IssueType != "Security Bug" || got.IssueTypeID != "10077" {
		t.Fatalf("created in %q as %q (%q), want PCI as Security Bug (10077)", got.ProjectKey, got.IssueType, got.IssueTypeID)
	}
}

// Naming the route's integration without a project takes the route's
// project; naming another integration (unrestricted route) keeps it.
func TestRoutes_NamedIntegration(t *testing.T) {
	h := newRouteHarness(t, "pci")
	h.routes.set = saved(toRoute("pci", ticketroute.Conditions{Tag: []string{"pci"}}, h.b.intg, "PCI"))
	if _, err := h.create(CreateTicketInput{IntegrationID: h.b.intg.String()}); err != nil {
		t.Fatal(err)
	}
	if h.b.lastInput.ProjectKey != "PCI" {
		t.Fatalf("project %q, want PCI", h.b.lastInput.ProjectKey)
	}
	if _, err := h.create(CreateTicketInput{IntegrationID: h.a.intg.String()}); err != nil {
		t.Fatal(err)
	}
	if h.a.calls != 1 || h.a.lastInput.ProjectKey != "SEC" {
		t.Fatalf("A calls %d project %q, want A/SEC", h.a.calls, h.a.lastInput.ProjectKey)
	}
}

// A saved table with no match uses the default project; the
// integration's own routing no longer applies.
func TestRoutes_SavedNoMatchUsesDefault(t *testing.T) {
	h := newRouteHarness(t)
	h.routes.set = saved(toRoute("pci", ticketroute.Conditions{Tag: []string{"pci"}}, h.b.intg, "PCI"))
	if _, err := h.create(CreateTicketInput{}); err != nil {
		t.Fatal(err)
	}
	if h.a.calls != 1 || h.a.lastInput.ProjectKey != "SEC" {
		t.Fatalf("A calls %d project %q", h.a.calls, h.a.lastInput.ProjectKey)
	}
}

func TestRoutes_Never(t *testing.T) {
	h := newRouteHarness(t, "noise")
	never := ticketroute.Route{ID: shared.NewID(), Name: "noise", Enabled: true, Kind: ticketroute.KindFinding,
		Mode: ticketroute.ModeNever, Conditions: ticketroute.Conditions{Tag: []string{"noise"}}}
	h.routes.set = saved(never)
	if _, err := h.create(CreateTicketInput{Route: ticketing.RouteAutomation}); !errors.Is(err, ticketroute.ErrRouteNever) {
		t.Fatalf("automatic: err = %v, want never", err)
	}
	if _, err := h.create(CreateTicketInput{Route: ticketing.RouteAutomation, ProjectKey: "SEC"}); !errors.Is(err, ticketroute.ErrRouteNever) {
		t.Fatalf("automatic with a project: err = %v, want never", err)
	}
	if _, err := h.create(CreateTicketInput{}); !errors.Is(err, ticketroute.ErrRouteNever) {
		t.Fatalf("person without a project: err = %v, want never", err)
	}
	if h.a.calls+h.b.calls != 0 {
		t.Fatal("a never route sent an issue")
	}
	if _, err := h.create(CreateTicketInput{ProjectKey: "SEC"}); err != nil {
		t.Fatalf("person choosing a project: %v", err)
	}
	if h.a.calls != 1 {
		t.Fatal("explicit create not sent")
	}
}

func TestRoutes_Restricted(t *testing.T) {
	h := newRouteHarness(t, "pci")
	r := toRoute("pci", ticketroute.Conditions{Tag: []string{"pci"}}, h.b.intg, "PCI")
	r.Restrict = true
	h.routes.set = saved(r)
	for name, in := range map[string]CreateTicketInput{
		"other integration": {IntegrationID: h.a.intg.String()},
		"other project":     {ProjectKey: "SEC"},
		"same site, other":  {IntegrationID: h.b.intg.String(), ProjectKey: "SEC"},
	} {
		if _, err := h.create(in); !errors.Is(err, ticketroute.ErrRouteRestricted) {
			t.Fatalf("%s: err = %v, want restricted", name, err)
		}
	}
	if h.a.calls+h.b.calls != 0 {
		t.Fatal("a restricted route let an issue out elsewhere")
	}
	if _, err := h.create(CreateTicketInput{ProjectKey: "pci"}); err != nil {
		t.Fatalf("the route's own project: %v", err)
	}
	if h.b.calls != 1 {
		t.Fatal("restricted destination not used")
	}
}

// The matched route's integration was deleted: refused, and the next
// route (or the default) is never used instead.
func TestRoutes_DestinationRemovedFailsClosed(t *testing.T) {
	h := newRouteHarness(t, "pci")
	gone := toRoute("pci", ticketroute.Conditions{Tag: []string{"pci"}}, h.b.intg, "PCI")
	gone.Destination.IntegrationID = nil
	h.routes.set = saved(gone, toRoute("all", ticketroute.Conditions{}, h.a.intg, "SEC"))
	if _, err := h.create(CreateTicketInput{}); !errors.Is(err, ticketroute.ErrDestinationRemoved) {
		t.Fatalf("err = %v, want destination removed", err)
	}
	if h.a.calls+h.b.calls != 0 {
		t.Fatal("fell back to another destination")
	}
}

// The table cannot be read, or the asset facts a route needs cannot be
// read: refused (a missing fact could mis-route a restricted finding).
func TestRoutes_ReadErrorsFailClosed(t *testing.T) {
	h := newRouteHarness(t)
	h.routes.getErr = errors.New("db down")
	if _, err := h.create(CreateTicketInput{}); err == nil {
		t.Fatal("created with an unreadable route table")
	}
	h.routes.getErr = nil
	group := shared.NewID().String()
	h.routes.set = saved(toRoute("grp", ticketroute.Conditions{AssetGroupID: []string{group}}, h.b.intg, "PAY"))
	h.routes.factsErr = errors.New("db down")
	if _, err := h.create(CreateTicketInput{}); err == nil {
		t.Fatal("created with unreadable asset facts")
	}
	if h.a.calls+h.b.calls != 0 {
		t.Fatal("an issue was sent")
	}
	// The asset is in the group: the group route matches.
	h.routes.factsErr = nil
	h.routes.facts[h.repo.finding.AssetID()] = ticketroute.AssetFacts{GroupIDs: []string{group}}
	if _, err := h.create(CreateTicketInput{}); err != nil {
		t.Fatal(err)
	}
	if h.b.calls != 1 || h.b.lastInput.ProjectKey != "PAY" {
		t.Fatalf("B calls %d project %q, want PAY", h.b.calls, h.b.lastInput.ProjectKey)
	}
}

// The table is read once per create, also through the policy gate.
func TestRoutes_AppliedOnce(t *testing.T) {
	h := newRouteHarness(t, "pci")
	h.routes.set = saved(toRoute("pci", ticketroute.Conditions{Tag: []string{"pci"}}, h.b.intg, "PCI"))
	in := CreateTicketInput{TenantID: h.tenant.String(), FindingID: h.repo.finding.ID().String()}
	if err := h.svc.applyRoute(context.Background(), h.tenant, h.repo.finding, &in); err != nil {
		t.Fatal(err)
	}
	if in.IntegrationID != h.b.intg.String() || in.ProjectKey != "PCI" || !in.routesApplied {
		t.Fatalf("not applied: %+v", in)
	}
	if _, err := h.svc.CreateTicketFromFinding(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if h.routes.getCalls != 1 {
		t.Fatalf("table read %d times, want 1", h.routes.getCalls)
	}
}

// Linking accepts a project a route sends to on that integration.
func TestRoutes_AllowedProjectsIncludeRoutes(t *testing.T) {
	h := newRouteHarness(t)
	h.routes.set = saved(toRoute("pci", ticketroute.Conditions{}, h.b.intg, "PCI"), toRoute("dev", ticketroute.Conditions{}, h.a.intg, "DEV"))
	m, _ := h.svc.mappingFor(context.Background(), h.tenant, h.b.intg)
	allowed, err := h.svc.allowedProjectsOf(context.Background(), h.tenant, h.b.intg, m)
	if err != nil {
		t.Fatal(err)
	}
	if !allowed["PCI"] || allowed["DEV"] {
		t.Fatalf("allowed = %v, want PCI and not A's DEV", allowed)
	}
}

// --- RouteService ---------------------------------------------------------

type memIntegrations struct{ rows []*integration.Integration }

func (m *memIntegrations) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*integration.Integration, error) {
	for _, i := range m.rows {
		if i.ID() == id && i.TenantID() == tenantID {
			return i, nil
		}
	}
	return nil, integration.ErrIntegrationNotFound
}

func (m *memIntegrations) ListByProvider(_ context.Context, tenantID shared.ID, p integration.Provider) ([]*integration.Integration, error) {
	var out []*integration.Integration
	for _, i := range m.rows {
		if i.TenantID() == tenantID && i.Provider() == p {
			out = append(out, i)
		}
	}
	return out, nil
}

type countingChecker struct {
	calls int
	err   error
}

func (c *countingChecker) CheckRouteDestination(context.Context, *integration.Integration, string, IssueTypeRef) error {
	c.calls++
	return c.err
}

func jiraIntegration(tenant shared.ID, name string, connected bool, cfg map[string]any) *integration.Integration {
	i := integration.NewIntegration(shared.NewID(), tenant, name, integration.CategoryTicketing, integration.ProviderJira, integration.AuthTypeAPIKey)
	if connected {
		i.SetConnected()
	}
	if cfg != nil {
		i.SetConfig(cfg)
	}
	return i
}

func TestRouteService_SaveValidatesDestinations(t *testing.T) {
	tenant, other := shared.NewID(), shared.NewID()
	mine := jiraIntegration(tenant, "Main site", true, nil)
	down := jiraIntegration(tenant, "Old site", false, nil)
	theirs := jiraIntegration(other, "Their site", true, nil)
	dirs := &memIntegrations{rows: []*integration.Integration{mine, down, theirs}}
	routes := &memRoutes{tenant: tenant}
	chk := &countingChecker{}
	rs := NewRouteService(routes, dirs, chk, nil)
	ctx := context.Background()

	if _, _, err := rs.Save(ctx, tenant, []ticketroute.Route{toRoute("x", ticketroute.Conditions{}, theirs.ID(), "SEC")}, 0, nil); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("another tenant's integration: err = %v", err)
	}
	if _, _, err := rs.Save(ctx, tenant, []ticketroute.Route{toRoute("x", ticketroute.Conditions{}, down.ID(), "SEC")}, 0, nil); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("disconnected integration: err = %v", err)
	}
	chk.err = errors.New("x")
	if _, _, err := rs.Save(ctx, tenant, []ticketroute.Route{toRoute("x", ticketroute.Conditions{}, mine.ID(), "NOPE")}, 0, nil); err == nil {
		t.Fatal("a destination the tracker refused was saved")
	}
	if routes.set.Saved() {
		t.Fatal("a refused table was stored")
	}
	chk.err, chk.calls = nil, 0
	never := ticketroute.Route{Name: "noise", Enabled: true, Kind: ticketroute.KindFinding, Mode: ticketroute.ModeNever}
	before, after, err := rs.Save(ctx, tenant, []ticketroute.Route{
		toRoute("a", ticketroute.Conditions{Severity: []string{"high"}}, mine.ID(), "SEC"),
		toRoute("b", ticketroute.Conditions{Severity: []string{"low"}}, mine.ID(), "sec"),
		never,
	}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if chk.calls != 1 {
		t.Fatalf("checker asked %d times, want once per distinct destination", chk.calls)
	}
	if before.Saved() || after.Revision != 1 || len(after.Routes) != 3 {
		t.Fatalf("before %+v after revision %d routes %d", before, after.Revision, len(after.Routes))
	}
	if _, _, err := rs.Save(ctx, tenant, nil, 0, nil); !errors.Is(err, ticketroute.ErrRevisionConflict) {
		t.Fatalf("stale revision: err = %v", err)
	}
}

// Before the first save the table shows each integration's own routing,
// the default integration first; an asset_group rule comes in disabled.
func TestRouteService_TableImportsIntegrationRouting(t *testing.T) {
	tenant := shared.NewID()
	a := jiraIntegration(tenant, "Main", true, map[string]any{"ticketing": map[string]any{"routing": []any{
		map[string]any{"match": map[string]any{"severity": []any{"critical"}, "scope": "external"}, "project_key": "ext", "issue_type": "Bug"},
		map[string]any{"match": map[string]any{"asset_group": "payments"}, "project_key": "PAY"},
	}}})
	b := jiraIntegration(tenant, "Sub", true, map[string]any{"ticketing": map[string]any{"routing": []any{
		map[string]any{"match": map[string]any{"tag": "pci"}, "project_key": "PCI"},
	}}})
	other := jiraIntegration(shared.NewID(), "Theirs", true, map[string]any{"ticketing": map[string]any{"routing": []any{
		map[string]any{"project_key": "LEAK"},
	}}})
	rs := NewRouteService(&memRoutes{tenant: tenant}, &memIntegrations{rows: []*integration.Integration{a, b, other}}, nil, nil)
	tbl, err := rs.Table(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	if !tbl.Imported || len(tbl.Routes) != 3 {
		t.Fatalf("imported %v routes %d, want 3 from this tenant only", tbl.Imported, len(tbl.Routes))
	}
	r0, r1, r2 := tbl.Routes[0], tbl.Routes[1], tbl.Routes[2]
	if *r0.Destination.IntegrationID != a.ID() || r0.Destination.ProjectKey != "EXT" || r0.Conditions.AssetScope[0] != "external" || !r0.Enabled {
		t.Fatalf("first route: %+v", r0)
	}
	if r1.Enabled || r1.Destination.ProjectKey != "PAY" {
		t.Fatalf("asset_group rule should come in disabled: %+v", r1)
	}
	if *r2.Destination.IntegrationID != b.ID() || r2.Conditions.Tag[0] != "pci" {
		t.Fatalf("third route: %+v", r2)
	}
}

func TestRouteService_ExplainDraft(t *testing.T) {
	h := newRouteHarness(t, "pci")
	rs := NewRouteService(h.routes, &memIntegrations{}, nil, h.svc)
	ctx := context.Background()
	ex, err := rs.Explain(ctx, h.tenant, h.repo.finding.ID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Source != "legacy" || ex.Dest == nil || ex.Dest.ProjectKey != "SEC" {
		t.Fatalf("not saved: %+v", ex)
	}
	draft := []ticketroute.Route{
		toRoute("dev", ticketroute.Conditions{Source: []string{"sast"}}, h.a.intg, "DEV"),
		toRoute("pci", ticketroute.Conditions{Tag: []string{"pci"}}, h.b.intg, "PCI"),
	}
	ex, err = rs.Explain(ctx, h.tenant, h.repo.finding.ID(), draft)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Source != "route" || ex.Position != 2 || ex.Dest.ProjectKey != "PCI" || ex.Facts.Severity != "high" {
		t.Fatalf("draft: %+v", ex)
	}
	if h.routes.set.Saved() {
		t.Fatal("a test stored the draft")
	}
	if _, err := rs.Explain(ctx, h.tenant, h.repo.finding.ID(), []ticketroute.Route{{Name: "bad"}}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("invalid draft: err = %v", err)
	}
}

// A type asked for by its id alone is kept: neither the organization's route,
// a rule of the connection nor the connection's own type replaces it.
func TestCreateTicket_IssueTypeIDAloneIsKept(t *testing.T) {
	route := toRoute("pci", ticketroute.Conditions{Tag: []string{"pci"}}, shared.ID{}, "PCI")
	route.Destination.IssueType, route.Destination.IssueTypeID = "Security Bug", "10077"
	rule := RoutingRule{ProjectKey: "PCI", IssueType: "Security Bug"}
	for _, c := range []struct {
		name    string
		arrange func(*routeHarness)
		in      CreateTicketInput
	}{
		{"organization's route", func(h *routeHarness) {
			r := route
			r.Destination.IntegrationID = &h.b.intg
			h.routes.set = saved(r)
		}, CreateTicketInput{}},
		{"rule of the connection", func(h *routeHarness) {
			m := DefaultMappingConfig()
			m.Routing = []RoutingRule{rule}
			h.svc.SetMappingResolver(fixedMapping(m))
		}, CreateTicketInput{}},
		{"type of the connection", func(*routeHarness) {}, CreateTicketInput{ProjectKey: "SEC"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newRouteHarness(t, "pci")
			c.arrange(h)
			c.in.IssueTypeID = "10099"
			if _, err := h.create(c.in); err != nil {
				t.Fatal(err)
			}
			got := h.a.lastInput
			if h.b.calls > 0 {
				got = h.b.lastInput
			}
			if h.a.calls+h.b.calls != 1 || got.IssueTypeID != "10099" || got.IssueType != "" {
				t.Fatalf("created with type %q (%q), want the id 10099 alone", got.IssueTypeID, got.IssueType)
			}
		})
	}
}
