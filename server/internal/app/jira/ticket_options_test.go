package jira

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/ticketpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/ticketroute"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// optMappings answers the published finding mappings of each connection.
type optMappings struct {
	types   map[shared.ID][]MappedType
	preview *TicketPreview
	asked   []string
}

func (m *optMappings) FindingTypes(_ context.Context, _, integrationID shared.ID) ([]MappedType, error) {
	return m.types[integrationID], nil
}

func (m *optMappings) PreviewFinding(_ context.Context, _, _ shared.ID, project, issueType string, _ shared.ID) (*TicketPreview, error) {
	m.asked = append(m.asked, project+"/"+issueType)
	return m.preview, nil
}

type optHarness struct {
	*routeHarness
	maps   *optMappings
	opts   *OptionsService
	policy *memPolicyRepo
}

func connectionWithID(tenant, id shared.ID, name string, connected bool) *integration.Integration {
	i := integration.NewIntegration(id, tenant, name, integration.CategoryTicketing, integration.ProviderJira, integration.AuthTypeAPIKey)
	if connected {
		i.SetConnected()
	}
	return i
}

func newOptHarness(t *testing.T, tags ...string) *optHarness {
	t.Helper()
	h := &optHarness{routeHarness: newRouteHarness(t, tags...), maps: &optMappings{types: map[shared.ID][]MappedType{}}, policy: newMemPolicyRepo(nil)}
	dir := &memIntegrations{rows: []*integration.Integration{
		connectionWithID(h.tenant, h.a.intg, "Main", true), connectionWithID(h.tenant, h.b.intg, "Second", true),
		connectionWithID(h.tenant, shared.NewID(), "Down", false), connectionWithID(shared.NewID(), shared.NewID(), "Theirs", true),
	}}
	h.opts = NewOptionsService(h.svc, dir, NewPolicyGate(h.svc, h.policy, dir, logger.NewNop()), h.maps)
	return h
}

func (h *optHarness) read(t *testing.T, pick TicketDestination) TicketOptions {
	t.Helper()
	o, err := h.opts.ForFinding(context.Background(), h.tenant, h.routeHarness.repo.finding.ID(), pick)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// The dialog opens with the destination the create would take, on the right
// site, and creating what it shows goes exactly there.
func TestTicketOptions_ChosenIsWhereTheCreateGoes(t *testing.T) {
	h := newOptHarness(t, "pci")
	r := toRoute("pci", ticketroute.Conditions{Tag: []string{"pci"}}, h.b.intg, "PCI")
	r.Destination.IssueType, r.Destination.IssueTypeID = "Security Bug", "10077"
	h.routes.set = saved(r)
	o := h.read(t, TicketDestination{})
	if o.Refusal != "" || o.Chosen == nil || o.Chosen.IntegrationID != h.b.intg.String() || o.Chosen.ProjectKey != "PCI" ||
		o.Chosen.IssueType != "Security Bug" || o.Chosen.IssueTypeID != "10077" {
		t.Fatalf("chosen = %+v, refusal %q", o.Chosen, o.Refusal)
	}
	if _, err := h.create(CreateTicketInput{IntegrationID: o.Chosen.IntegrationID, ProjectKey: o.Chosen.ProjectKey,
		IssueType: o.Chosen.IssueType, IssueTypeID: o.Chosen.IssueTypeID}); err != nil {
		t.Fatal(err)
	}
	if got := h.b.lastInput; h.a.calls != 0 || got.ProjectKey != "PCI" || got.IssueTypeID != "10077" {
		t.Fatalf("created %+v on B (%d on A)", got, h.a.calls)
	}
}

// Only projects tickets already go to are named, each with its site; a
// connection that is down or another organization's is not.
func TestTicketOptions_OnlyTicketProjects(t *testing.T) {
	h := newOptHarness(t)
	h.maps.types[h.b.intg] = []MappedType{{ProjectKey: "PAY", ID: "1", Name: "Finding"}, {ProjectKey: "PAY", ID: "2", Name: "Bug"}}
	h.svc.SetProfileSource(&stubProfiles{projects: []string{"PAY"}})
	o := h.read(t, TicketDestination{})
	var got []string
	for _, p := range o.Projects {
		types := make([]string, 0, len(p.Types))
		for _, it := range p.Types {
			types = append(types, it.Name)
		}
		got = append(got, p.IntegrationName+" "+p.ProjectKey+" ["+strings.Join(types, " ")+"]")
	}
	// PAY is mapped on Second only: there it offers the mapped types, on Main
	// the connection's own type.
	want := "Main PAY [Bug], Main SEC [Bug], Second PAY [Bug Finding], Second SEC [Bug]"
	if s := strings.Join(got, ", "); s != want {
		t.Fatalf("projects = %s\nwant       %s", s, want)
	}
	if o.Projects[0].Site != h.a.site {
		t.Errorf("site = %q, want %q", o.Projects[0].Site, h.a.site)
	}
	b, _ := json.Marshal(o)
	if strings.Contains(string(b), "Theirs") || strings.Contains(string(b), "Down") {
		t.Fatalf("named a connection tickets cannot go to: %s", b)
	}
}

// A project without a published mapping gets the built-in ticket: the answer
// says full text and shows it, with secrets removed. With one, the mapping
// decides.
func TestTicketOptions_WhatIsSent(t *testing.T) {
	h := newOptHarness(t)
	o := h.read(t, TicketDestination{})
	if o.Sends == nil || o.Sends.Level != "full" || len(o.Sends.Fields) == 0 || o.Sends.Fields[0].Name != "Summary" ||
		o.Sends.Fields[0].Value != ticketSummary(h.routeHarness.repo.finding, "") {
		t.Fatalf("without a mapping = %+v", o.Sends)
	}
	h.maps.preview = &TicketPreview{Level: "summary", Fields: []TicketField{{Name: "Summary", Value: "x"}}}
	if o = h.read(t, TicketDestination{}); o.Sends.Level != "summary" {
		t.Fatalf("with a mapping = %+v", o.Sends)
	}
}

// Another destination is previewed only when tickets may go there.
func TestTicketOptions_Pick(t *testing.T) {
	h := newOptHarness(t)
	pick := TicketDestination{IntegrationID: h.b.intg.String(), ProjectKey: "sec"}
	if o := h.read(t, pick); o.Chosen.IntegrationID != h.b.intg.String() || o.Chosen.ProjectKey != "SEC" || o.Chosen.IssueType != "Bug" {
		t.Fatalf("chosen = %+v", o.Chosen)
	}
	for name, bad := range map[string]TicketDestination{
		"project no ticket goes to": {IntegrationID: h.a.intg.String(), ProjectKey: "HR"},
		"unknown connection":        {IntegrationID: shared.NewID().String(), ProjectKey: "SEC"},
		"type not offered":          {IntegrationID: h.a.intg.String(), ProjectKey: "SEC", IssueType: "Epic"},
		"half a destination":        {ProjectKey: "SEC"},
	} {
		if _, err := h.opts.ForFinding(context.Background(), h.tenant, h.routeHarness.repo.finding.ID(), bad); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: err = %v, want a validation error", name, err)
		}
	}
}

// Rules that forbid or narrow the destination show before Create.
func TestTicketOptions_RouteRules(t *testing.T) {
	h := newOptHarness(t, "pci")
	pci := ticketroute.Conditions{Tag: []string{"pci"}}
	restricted := toRoute("pci", pci, h.b.intg, "PCI")
	restricted.Restrict = true
	h.routes.set = saved(restricted)
	if o := h.read(t, TicketDestination{}); len(o.Projects) != 1 || o.Projects[0].ProjectKey != "PCI" {
		t.Fatalf("restricted: %+v", o.Projects)
	}
	h.routes.set = saved(ticketroute.Route{ID: shared.NewID(), Name: "noise", Enabled: true, Kind: ticketroute.KindFinding, Mode: ticketroute.ModeNever, Conditions: pci})
	if o := h.read(t, TicketDestination{}); o.Refusal != "" || o.Chosen != nil || o.Sends != nil || len(o.Projects) == 0 {
		t.Fatalf("never: a person must choose, got %+v", o)
	}
	gone := toRoute("gone", pci, h.b.intg, "PCI")
	gone.Destination.IntegrationID = nil
	h.routes.set = saved(gone)
	if o := h.read(t, TicketDestination{}); o.Refusal != RefusalDestinationRemoved || o.Sends != nil {
		t.Fatalf("removed destination: %+v", o)
	}
}

// A finding that may not leave gets the reason, and nothing about projects
// or content.
func TestTicketOptions_OutboundRefusal(t *testing.T) {
	for tlp, want := range map[pentest.TLP]string{pentest.TLPAmber: "pentest_campaign_route_only", pentest.TLPRed: "pentest_campaign_route_only"} {
		s, f, _ := pentestSetup(t, tlp, &siteClient{intg: shared.NewID(), site: "https://a.atlassian.net"})
		maps := &optMappings{}
		o, err := NewOptionsService(s, &memIntegrations{}, nil, maps).ForFinding(context.Background(), f.TenantID(), f.ID(), TicketDestination{})
		if err != nil {
			t.Fatal(err)
		}
		if o.Refusal != want || o.Chosen != nil || o.Sends != nil || len(o.Projects) != 0 || len(maps.asked) != 0 {
			t.Errorf("%s: %+v", tlp, o)
		}
		if o.CampaignID != f.PentestCampaignID().String() {
			t.Errorf("%s: campaign %q", tlp, o.CampaignID)
		}
	}
}

func TestTicketOptions_BelowPolicyAndExistingTickets(t *testing.T) {
	h := newOptHarness(t)
	h.svc.SetLinkStore(&memLinks{rows: []*ticketlink.Link{
		findingLink(t, h.tenant, h.a.intg, h.routeHarness.repo.finding.ID(), h.a.site, "SEC-7", "7")}})
	h.policy.policy = &ticketpolicy.Policy{MinSeverity: "critical"}
	o := h.read(t, TicketDestination{})
	if o.BelowPolicy != (h.routeHarness.repo.finding.Severity() != "critical") {
		t.Errorf("below policy = %v", o.BelowPolicy)
	}
	if len(o.Tickets) != 1 || o.Tickets[0].Key != "SEC-7" || o.Tickets[0].URL != h.a.site+"/browse/SEC-7" {
		t.Errorf("tickets = %+v", o.Tickets)
	}
}
