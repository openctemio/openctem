package scanrun

import (
	"context"
	"strings"
	"testing"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type oneExclusion struct {
	scopedom.ExclusionRepository
	list []*scopedom.Exclusion
}

func (o oneExclusion) ListActive(context.Context, shared.ID) ([]*scopedom.Exclusion, error) {
	return o.list, nil
}

type fixedAddresses map[string][]string

func (f fixedAddresses) AddressesOf(_ context.Context, _ shared.ID, names []string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, n := range names {
		if a, ok := f[n]; ok {
			out[n] = a
		}
	}
	return out, nil
}

// RecordedAddresses is the reader of the scope service.
func (f fixedAddresses) RecordedAddresses(_ context.Context, _ shared.ID, names, _ []string) ([]scopedom.RecordedAddress, error) {
	var out []scopedom.RecordedAddress
	for _, n := range names {
		for _, a := range f[strings.ToLower(n)] {
			out = append(out, scopedom.RecordedAddress{Name: n, Address: a})
		}
	}
	return out, nil
}

// The dedicated address of an excluded name is not handed to the next step.
func TestChainedStep_ExcludedNamesAddress(t *testing.T) {
	f := newChainFixture(t)
	e, err := scopedom.NewExclusion(f.run.TenantID, scopedom.ExclusionTypeDomain, "vpn.acme.com", "test", nil, "requester")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.TakeEffect("requester"); err != nil {
		t.Fatal(err)
	}
	svc := scope.NewService(nil, oneExclusion{list: []*scopedom.Exclusion{e}}, nil, logger.NewNop())
	addrs := fixedAddresses{"vpn.acme.com": {"203.0.113.7"}, "www.acme.com": {"203.0.113.7"}}
	svc.SetRecordedAddresses(addrs)
	gate := scanapp.NewTargetGate(svc, f.attr, zoneList{}, nil, logger.NewNop())
	scanapp.WithActScope(f.acts)(gate)
	scanapp.WithNameAddresses(addrs)(gate)
	f.s.targetGate = gate

	f.seed("subs", "acme.com", 0, nil)
	f.settle("subs", scanrun.StepRunStatusCompleted)
	f.output("subs", "vpn.acme.com", "subdomain", "", "")
	f.output("subs", "www.acme.com", "subdomain", "", "")
	f.schedule(t)
	if dns := f.commandTargets(t, 0); contains(dns, "vpn.acme.com") || !contains(dns, "www.acme.com") {
		t.Fatalf("control: dnsx targets = %v", dns)
	}
	f.settle("dns", scanrun.StepRunStatusCompleted)
	f.hops.outputs[f.sr["dns"]] = []scanrun.StepOutput{
		{StepRunID: f.sr["dns"], AssetID: shared.NewID(), Name: "www.acme.com", Type: "subdomain"},
		{StepRunID: f.sr["dns"], AssetID: shared.NewID(), Name: "203.0.113.7", Type: "ip_address"},
	}
	f.schedule(t)
	ports := f.commandTargets(t, 1)
	if contains(ports, "203.0.113.7") || !contains(ports, "www.acme.com") {
		t.Fatalf("naabu targets = %v, want www.acme.com without 203.0.113.7", ports)
	}
}

type switchedAddresses struct {
	fixedAddresses
	err error
}

func (a *switchedAddresses) RecordedAddresses(ctx context.Context, tenant shared.ID, names, parents []string) ([]scopedom.RecordedAddress, error) {
	if a.err != nil {
		return nil, a.err
	}
	return a.fixedAddresses.RecordedAddresses(ctx, tenant, names, parents)
}

// While the addresses of excluded names cannot be read, a chained step sends
// nothing and stays pending; the next pass over the run queues it.
func TestChainedStep_WaitsForItsScopeCheck(t *testing.T) {
	f := newChainFixture(t)
	e, err := scopedom.NewExclusion(f.run.TenantID, scopedom.ExclusionTypeDomain, "vpn.acme.com", "test", nil, "requester")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.TakeEffect("requester"); err != nil {
		t.Fatal(err)
	}
	svc := scope.NewService(nil, oneExclusion{list: []*scopedom.Exclusion{e}}, nil, logger.NewNop())
	addrs := &switchedAddresses{fixedAddresses: fixedAddresses{"vpn.acme.com": {"203.0.113.7"}}, err: context.DeadlineExceeded}
	svc.SetRecordedAddresses(addrs)
	gate := scanapp.NewTargetGate(svc, f.attr, zoneList{}, nil, logger.NewNop())
	scanapp.WithActScope(f.acts)(gate)
	f.s.targetGate = gate

	f.settle("subs", scanrun.StepRunStatusCompleted)
	f.settle("dns", scanrun.StepRunStatusCompleted)
	f.output("dns", "203.0.113.7", "ip_address", "", "")
	f.output("dns", "203.0.113.8", "ip_address", "", "")
	f.schedule(t)
	if len(f.cmds.created) != 0 || f.store.rows["ports"].Status != scanrun.StepRunStatusPending || f.run.IsComplete() {
		t.Fatalf("commands %v, step %+v, run %s", f.cmds.created, f.store.rows["ports"], f.run.Status)
	}
	addrs.err = nil
	f.schedule(t)
	if ports := f.commandTargets(t, 0); contains(ports, "203.0.113.7") || !contains(ports, "203.0.113.8") {
		t.Fatalf("naabu targets = %v", ports)
	}
}
