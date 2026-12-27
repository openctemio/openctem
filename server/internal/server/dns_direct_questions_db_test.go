package server

import (
	"context"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/openctemio/contract/dnsposture"

	easmdnsapp "github.com/openctemio/openctem/server/internal/app/easmdns"
	"github.com/openctemio/openctem/server/pkg/dnsprobe/dnstest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// lameZone is an Asker for a zone whose parent name server delegates every
// name to a server that does not serve it. It lists who was asked directly.
type lameZone struct{ direct []string }

func (z *lameZone) Ask(_ context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
	rec := func(name, typ, data string) []dnsposture.Record {
		return []dnsposture.Record{{Name: name, Type: typ, Data: data}}
	}
	ok := dnsposture.Reply{RCode: dnsposture.RCodeNoError}
	switch {
	case q.Server == "198.51.100.1":
		z.direct = append(z.direct, q.Server)
		ok.Authority = rec(q.Name, "NS", "ns.provider.example.net")
	case q.Server != "":
		z.direct = append(z.direct, q.Server)
		return dnsposture.Reply{RCode: dnsposture.RCodeRefused}, nil
	case q.Name == "example.com" && q.Type == "NS":
		ok.Records = rec(q.Name, "NS", "ns1.example.com")
	case q.Name == "ns1.example.com":
		ok.Records = rec(q.Name, "A", "198.51.100.1")
	case q.Name == "ns.provider.example.net":
		ok.Records = rec(q.Name, "A", "203.0.113.1")
	default:
		return dnsposture.Reply{RCode: dnsposture.RCodeServFail}, nil
	}
	return ok, nil
}

// The server as it is built for production asks name servers directly about a
// name that is not excluded, and not about an excluded one. Without the scope
// exclusions in the wiring no name server is ever asked, and lame delegations
// are no longer found without anybody noticing: this test fails then.
func TestNameServersAreAskedDirectly_DB(t *testing.T) {
	resolver, err := dnstest.Start(map[string]dnstest.Entry{
		"dev.example.com": {RCode: dnsmessage.RCodeServerFailure}, "ops.example.com": {RCode: dnsmessage.RCodeServerFailure},
		"example.com": {NS: []string{"ns1.example.com"}}, "ns1.example.com": {A: []string{"198.51.100.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resolver.Close)
	t.Setenv("EASM_DNS_CHECKS_ENABLED", "true")
	t.Setenv("EASM_DNS_RESOLVER", resolver.Addr)
	h := newXOStack(t)
	ctx := context.Background()
	h.exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by)
		VALUES ($1, 'subdomain', 'ops.example.com', 'fragile', 'active', 'a', NOW(), 'c')`, h.tenantA.String())

	// The collector of the built services.
	for name, want := range map[string]int{"dev.example.com": 2, "ops.example.com": 0} {
		z := &lameZone{}
		out, err := h.services.dnsCollector(z).Collect(ctx, h.tenantA, dnsposture.Input{Domain: "example.com", Names: []string{name}, Sets: []dnsposture.Set{dnsposture.SetDelegation}})
		if err != nil || !out.Complete(dnsposture.SetDelegation) {
			t.Fatalf("%s: %v %+v", name, err, out.Sets)
		}
		if len(z.direct) != want {
			t.Errorf("%s: name servers asked directly: %v, want %d", name, z.direct, want)
		}
	}

	// The check of the built services. The parent's name server is at a
	// documentation address, so nobody answers there: nothing is concluded,
	// and the check gives no reason why it did not ask.
	if h.services.EASMDNS == nil {
		t.Fatal("the DNS checks are not built")
	}
	assets := map[string]shared.ID{"dev.example.com": shared.NewID(), "ops.example.com": shared.NewID()}
	for name, id := range assets {
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, $3, 'subdomain', 'active')`, id.String(), h.tenantA.String(), name)
	}
	if res, err := h.services.EASMDNS.MonitorTenant(ctx, h.tenantA); err != nil || res.Checked != 2 || res.Unknown != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	for name, want := range map[string]string{"dev.example.com": easmdnsapp.OutcomeUnknown, "ops.example.com": easmdnsapp.OutcomeExcluded} {
		var outcome, lastErr string
		if err := h.db.QueryRowContext(ctx, `SELECT last_outcome, last_error FROM asset_coverage
			WHERE tenant_id = $1 AND asset_id = $2 AND capability = 'dns.dangling'`, h.tenantA.String(), assets[name].String()).Scan(&outcome, &lastErr); err != nil {
			t.Fatal(err)
		}
		if outcome != want || lastErr != "" {
			t.Errorf("%s: outcome %q, error %q, want %q", name, outcome, lastErr, want)
		}
	}
}
