package rulesuggest

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakePipelines struct {
	repos  []NamedCount
	byAttr map[string][]Count
	calls  int
}

func (f *fakePipelines) RepositoryOpenCounts(context.Context, shared.ID, *shared.DataScope, int) ([]NamedCount, error) {
	f.calls++
	return f.repos, nil
}

func (f *fakePipelines) OpenFindingsByAsset(_ context.Context, _ shared.ID, _ *shared.DataScope, attr string, _ int) ([]Count, error) {
	f.calls++
	return f.byAttr[attr], nil
}

type fakeGates struct {
	list    []cirun.GatePolicy
	builtin cirun.GatePolicy
}

func (f *fakeGates) ListGatePolicies(context.Context, shared.ID) ([]cirun.GatePolicy, error) {
	return f.list, nil
}

func (f *fakeGates) BuiltinGatePolicy(context.Context, shared.ID) cirun.GatePolicy { return f.builtin }

type fakeIntegrations struct{ in *integration.Integration }

func (f *fakeIntegrations) GetByTenantAndID(_ context.Context, tenantID, id integration.ID) (*integration.Integration, error) {
	if f.in == nil || f.in.ID() != id || f.in.TenantID() != tenantID {
		return nil, integration.ErrIntegrationNotFound
	}
	return f.in, nil
}

func pipelineService(p *fakePipelines, g *fakeGates, i *fakeIntegrations, fs *fakeFindings) *Service {
	svc := NewService(&fakeStore{}, &fakeSettings{}, &fakeGroupRules{})
	svc.SetMoreKinds(fs, nil, nil, nil)
	svc.SetPipelineKinds(p, g, i)
	return svc
}

func TestCIGate_TightenWhenOrganizationIsWeaker(t *testing.T) {
	repoWithPolicy := shared.NewID()
	p := &fakePipelines{repos: []NamedCount{{ID: repoWithPolicy.String(), Name: "app-a", N: 9}, {ID: "r2", Name: "app-b", N: 4}}}
	g := &fakeGates{builtin: cirun.BuiltinGatePolicy(false), // warn: weaker
		list: []cirun.GatePolicy{{ScopeType: cirun.ScopeRepository, ScopeID: &repoWithPolicy}}}
	res, err := pipelineService(p, g, &fakeIntegrations{}, &fakeFindings{}).Suggest(context.Background(), shared.NewID(),
		Request{Kind: KindCIGate, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ids(res), ","); got != "data.repository.r2,template.strictRepository" {
		t.Fatalf("got %s", got)
	}
	for _, s := range res.Suggestions {
		d := s.Rule.(GatePolicyDraft)
		if !s.Tighten || d.Mode != cirun.ModeEnforce || d.FailOnSeverity != "high" || !d.FailOnKEV || d.ScopeType != cirun.ScopeRepository {
			t.Fatalf("%s: %+v", s.ID, d)
		}
	}
	if res.Suggestions[0].Params["repository"] != "app-b" || res.Suggestions[1].Rule.(GatePolicyDraft).ScopeID != "" {
		t.Fatalf("params or template scope: %+v", res.Suggestions)
	}
}

func TestCIGate_NothingWhenOrganizationIsAsStrict(t *testing.T) {
	p := &fakePipelines{repos: []NamedCount{{ID: "r1", Name: "app", N: 3}}}
	for name, g := range map[string]*fakeGates{
		"built-in enforce": {builtin: cirun.BuiltinGatePolicy(true)},
		"saved stricter": {builtin: cirun.BuiltinGatePolicy(false), list: []cirun.GatePolicy{func() cirun.GatePolicy {
			pol := cirun.DefaultGatePolicy()
			pol.ScopeType, pol.FailOnSeverity, pol.NewFindingsOnly = cirun.ScopeTenant, "medium", false
			return pol
		}()}},
	} {
		res, err := pipelineService(p, g, &fakeIntegrations{}, &fakeFindings{}).Suggest(context.Background(), shared.NewID(),
			Request{Kind: KindCIGate, WithData: true})
		if err != nil || len(res.Suggestions) != 0 {
			t.Fatalf("%s: %v %v", name, ids(res), err)
		}
	}
}

func ticketing(t *testing.T, tenantID shared.ID, cfg map[string]any) *integration.Integration {
	t.Helper()
	in := integration.NewIntegration(shared.NewID(), tenantID, "Jira", integration.CategoryTicketing, integration.Provider("jira"), integration.AuthTypeAPIKey)
	in.SetConfig(cfg)
	return in
}

func TestTicketRouting_DataFirstMinusExistingRules(t *testing.T) {
	tid := shared.NewID()
	in := ticketing(t, tid, map[string]any{"ticketing": map[string]any{"routing": []any{
		map[string]any{"project_key": "SEC", "match": map[string]any{"severity": []any{"High", "critical"}}},
	}}})
	p := &fakePipelines{byAttr: map[string][]Count{
		"scope":       {{"internal", 40}, {"external", 12}},
		"criticality": {{"critical", 5}},
	}}
	res, err := pipelineService(p, &fakeGates{}, &fakeIntegrations{in: in}, &fakeFindings{open: 7}).Suggest(context.Background(), tid,
		Request{Kind: KindTicketRouting, ObjectID: in.ID(), WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	// Critical and high is already routed; internal is not a routable scope;
	// the external template repeats the data line and is dropped.
	if got := strings.Join(ids(res), ","); got != "data.scope.external,data.criticalAssets" {
		t.Fatalf("got %s", got)
	}
	for _, s := range res.Suggestions {
		if s.Tighten {
			t.Fatalf("%s: routing is never marked tighten", s.ID)
		}
	}
}

func TestTicketRouting_OtherTenantOrNotTicketingIsNotFound(t *testing.T) {
	tid := shared.NewID()
	in := ticketing(t, tid, nil)
	svc := pipelineService(&fakePipelines{}, &fakeGates{}, &fakeIntegrations{in: in}, &fakeFindings{})
	if _, err := svc.Suggest(context.Background(), shared.NewID(), Request{Kind: KindTicketRouting, ObjectID: in.ID()}); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("other tenant: %v", err)
	}
	scm := integration.NewIntegration(shared.NewID(), tid, "Git", integration.CategorySCM, integration.Provider("github"), integration.AuthTypeAPIKey)
	svc = pipelineService(&fakePipelines{}, &fakeGates{}, &fakeIntegrations{in: scm}, &fakeFindings{})
	if _, err := svc.Suggest(context.Background(), tid, Request{Kind: KindTicketRouting, ObjectID: scm.ID()}); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("not ticketing: %v", err)
	}
	if _, err := svc.Suggest(context.Background(), tid, Request{Kind: KindTicketRouting}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no id: %v", err)
	}
	// Without data: templates only, no count read.
	p := &fakePipelines{}
	res, err := pipelineService(p, &fakeGates{}, &fakeIntegrations{in: in}, &fakeFindings{}).Suggest(context.Background(), tid,
		Request{Kind: KindTicketRouting, ObjectID: in.ID()})
	if err != nil || strings.Join(ids(res), ",") != "template.urgent,template.external" || p.calls != 0 {
		t.Fatalf("templates only: %v %v (reads %d)", ids(res), err, p.calls)
	}
}
