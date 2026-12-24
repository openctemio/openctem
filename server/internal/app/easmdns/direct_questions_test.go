package easmdns

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/dnsposture"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/dnsprobe"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// exclusionRows serves ListActive only; anything else panics.
type exclusionRows struct {
	scopedom.ExclusionRepository
	rows map[shared.ID][]*scopedom.Exclusion
	err  error
}

func (r *exclusionRows) ListActive(_ context.Context, tenant shared.ID) ([]*scopedom.Exclusion, error) {
	return r.rows[tenant], r.err
}

// excluding is the scope service with one approved exclusion for each pair of
// type and pattern.
func excluding(tenant shared.ID, pairs ...string) *scopeapp.Service {
	now := time.Now()
	rows := map[shared.ID][]*scopedom.Exclusion{}
	for i := 0; i+1 < len(pairs); i += 2 {
		rows[tenant] = append(rows[tenant], scopedom.ReconstituteExclusion(shared.NewID(), tenant, scopedom.ExclusionType(pairs[i]), pairs[i+1],
			"test", scopedom.StatusActive, nil, "approver", &now, "requester", now, now))
	}
	return scopeapp.NewService(nil, &exclusionRows{rows: rows}, nil, logger.NewNop())
}

func unreadableExclusions() *scopeapp.Service {
	return scopeapp.NewService(nil, &exclusionRows{err: errors.New("db down")}, nil, logger.NewNop())
}

// noExclusions is an organization that excluded nothing.
var noExclusions = excluding(shared.NewID())

// directTo lists the servers that were asked directly.
func directTo(s *scriptedDNS) []string {
	var out []string
	for _, a := range s.asked {
		ip, _, _ := strings.Cut(a, " ")
		out = append(out, ip)
	}
	return out
}

// dev.example.com is a lame delegation (world): the resolver answers SERVFAIL,
// so only direct questions on port 53 can tell. An exclusion means "do not
// test this system", so nothing excluded is asked directly: not about an
// excluded name, and no excluded name server, by its name or by the address
// that would be dialed.
func TestExcludedIsNeverAskedDirectly(t *testing.T) {
	const parent, a, b = "198.51.100.1", "203.0.113.1", "203.0.113.2"
	for what, c := range map[string]struct {
		exclusion []string
		never     []string // servers that must not be asked
		servers   string   // the name servers left out, as stored
	}{
		"the name":                 {[]string{"subdomain", "dev.example.com"}, []string{parent, a, b}, ""},
		"everything in the zone":   {[]string{"domain", "*.example.com"}, []string{parent, a, b}, ""},
		"a name server, by name":   {[]string{"domain", "a.provider.net"}, []string{a}, "a.provider.net"},
		"a name server, address":   {[]string{"ip_address", b}, []string{b}, "b.provider.net"},
		"both servers, a network":  {[]string{"cidr", "203.0.113.0/24"}, []string{a, b}, "a.provider.net, b.provider.net"},
		"the parent's server":      {[]string{"subdomain", "ns1.example.com"}, []string{parent, a, b}, "ns1.example.com"},
		"the parent's address":     {[]string{"ip_address", parent}, []string{parent, a, b}, "ns1.example.com"},
		"the name and its servers": {[]string{"subdomain", "dev.example.com", "cidr", "203.0.113.0/24"}, []string{parent, a, b}, ""},
	} {
		t.Run(what, func(t *testing.T) {
			name := Target{AssetID: shared.NewID(), Name: "dev.example.com"}
			tenant, store, dns := shared.NewID(), newMemStore(name), world(map[string]authReply{}, map[string]authReply{})
			svc := NewService(Direct{DNS: scriptedAsker{dns}, Exclusions: excluding(tenant, c.exclusion...)}, store, store, logger.NewNop())
			res, err := svc.MonitorTenant(context.Background(), tenant)
			if err != nil || res.Checked != 1 || res.Unknown != 1 || res.Found != 0 || len(store.exposure) != 0 {
				t.Fatalf("%+v %v, exposures %d", res, err, len(store.exposure))
			}
			for _, ip := range directTo(dns) {
				if slices.Contains(c.never, ip) {
					t.Errorf("asked %s directly", ip)
				}
			}
			k := name.AssetID.String() + "|dangling"
			if store.states[k] != OutcomeExcluded || store.errs[k] != c.servers {
				t.Errorf("outcome %q, stored %q", store.states[k], store.errs[k])
			}
		})
	}
}

// The address that is dialed counts, not the name the server goes by: a name
// server that shares its address with an excluded one is not asked either.
func TestNameServerOnAnExcludedServersAddress(t *testing.T) {
	tenant, dns := shared.NewID(), world(map[string]authReply{}, map[string]authReply{})
	dns.recursive[key("b.provider.net", dnsprobe.TypeA)] = aRec("b.provider.net", "203.0.113.1")
	out, err := Direct{DNS: scriptedAsker{dns}, Exclusions: excluding(tenant, "domain", "a.provider.net")}.Collect(context.Background(), tenant,
		dnsposture.Input{Domain: "example.com", Names: []string{"dev.example.com"}, Sets: []dnsposture.Set{dnsposture.SetDelegation}})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(directTo(dns), "203.0.113.1") {
		t.Errorf("asked the excluded machine: %v", dns.asked)
	}
	if d, _ := checkDangling(context.Background(), newCollectedAnswers(out), "dev.example.com"); d.Outcome != OutcomeExcluded {
		t.Errorf("%+v", d)
	}
}

// When the exclusions cannot be read nobody is asked directly, and nothing is
// concluded. The resolver is still asked.
func TestUnreadableExclusionsAskNobodyDirectly(t *testing.T) {
	for what, src := range map[string]ExclusionSource{"read fails": unreadableExclusions(), "not wired": nil} {
		lame, plain := Target{AssetID: shared.NewID(), Name: "dev.example.com"}, Target{AssetID: shared.NewID(), Name: "www.example.com"}
		store, dns := newMemStore(lame, plain), world(map[string]authReply{}, map[string]authReply{})
		res, err := NewService(Direct{DNS: scriptedAsker{dns}, Exclusions: src}, store, store, logger.NewNop()).MonitorTenant(context.Background(), shared.NewID())
		if err != nil || res.Checked != 2 || res.Unknown != 1 || res.Found != 0 {
			t.Fatalf("%s: %+v %v", what, res, err)
		}
		if len(dns.asked) != 0 {
			t.Errorf("%s: asked directly: %v", what, dns.asked)
		}
		k := lame.AssetID.String() + "|dangling"
		if store.states[k] != OutcomeUnknown || !strings.Contains(store.errs[k], "exclusions") {
			t.Errorf("%s: outcome %q, stored %q", what, store.states[k], store.errs[k])
		}
		if got := store.states[plain.AssetID.String()+"|dangling"]; got != OutcomeOK {
			t.Errorf("%s: a name the resolver answers for is %q", what, got)
		}
	}
}

// A lame delegation found before the exclusion stays open: it was not
// checked, so it is neither fixed nor found again.
func TestExclusionKeepsTheExposure(t *testing.T) {
	name := Target{AssetID: shared.NewID(), Name: "dev.example.com"}
	for what, exclusion := range map[string][]string{
		"the name": {"subdomain", "dev.example.com"}, "a server": {"domain", "a.provider.net"}, "an address": {"ip_address", "203.0.113.2"}, "unreadable": nil,
	} {
		tenant, store := shared.NewID(), newMemStore(name)
		dns := world(map[string]authReply{}, map[string]authReply{})
		direct := Direct{DNS: scriptedAsker{dns}, Exclusions: noExclusions}
		if res, err := NewService(direct, store, store, logger.NewNop()).MonitorTenant(context.Background(), tenant); err != nil || res.Found != 1 {
			t.Fatalf("%s: first run %+v %v", what, res, err)
		}
		// Both servers serve the zone now. Nobody may look.
		dns.auth["203.0.113.1"], dns.auth["203.0.113.2"] = soaOK, soaOK
		direct.Exclusions = excluding(tenant, exclusion...)
		if exclusion == nil {
			direct.Exclusions = unreadableExclusions()
		}
		res, err := NewService(direct, store, store, logger.NewNop()).MonitorTenant(context.Background(), tenant)
		if err != nil || res.Unknown != 1 || res.Found != 0 || res.Resolved != 0 || len(store.exposure) != 1 {
			t.Fatalf("%s: second run %+v %v", what, res, err)
		}
		for fp := range store.exposure {
			if store.state[fp] != "active" {
				t.Errorf("%s: exposure is %s", what, store.state[fp])
			}
		}
	}
}

// Nothing changes for the rest: an exclusion of something else, or of another
// organization, leaves the check as it was. A server that serves the zone at
// one address needs no second one.
func TestNotExcludedIsStillJudged(t *testing.T) {
	name := Target{AssetID: shared.NewID(), Name: "dev.example.com"}
	tenant := shared.NewID()
	for what, src := range map[string]ExclusionSource{
		"nothing excluded":        noExclusions,
		"something else excluded": excluding(tenant, "subdomain", "old.example.com", "cidr", "192.0.2.0/24", "domain", "provider.net"),
		"another organization":    excluding(shared.NewID(), "subdomain", "dev.example.com", "cidr", "203.0.113.0/24"),
	} {
		store := newMemStore(name)
		res, err := NewService(Direct{DNS: scriptedAsker{world(map[string]authReply{}, map[string]authReply{})}, Exclusions: src}, store, store, logger.NewNop()).
			MonitorTenant(context.Background(), tenant)
		if err != nil || res.Found != 1 || store.states[name.AssetID.String()+"|dangling"] != OutcomeDanglingNS {
			t.Errorf("%s: %+v %v", what, res, err)
		}
	}
}

// One job holds an excluded name and another one behind the same name
// servers. The question that was held back does not count as a server that
// stays silent, or the other name would be called lame.
func TestHeldBackIsNotSilent(t *testing.T) {
	excluded, other := Target{AssetID: shared.NewID(), Name: "dev.example.com"}, Target{AssetID: shared.NewID(), Name: "eng.example.com"}
	dns := world(soaOK, soaOK)
	dns.recursive[key("eng.example.com", dnsprobe.TypeA)] = dnsprobe.Answer{RCode: dnsprobe.RCodeServFail}
	dns.auth["198.51.100.1"][key("eng.example.com", dnsprobe.TypeNS)] = authReply{ans: dnsprobe.Answer{RCode: dnsprobe.RCodeSuccess, Authority: ns("eng.example.com", "a.provider.net")}}
	dns.auth["203.0.113.1"] = map[string]authReply{} // refuses eng.example.com: lame
	tenant, store := shared.NewID(), newMemStore(excluded, other)
	res, err := NewService(Direct{DNS: scriptedAsker{dns}, Exclusions: excluding(tenant, "subdomain", "dev.example.com")}, store, store, logger.NewNop()).
		MonitorTenant(context.Background(), tenant)
	if err != nil || res.Found != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if got := store.states[excluded.AssetID.String()+"|dangling"]; got != OutcomeExcluded {
		t.Errorf("the excluded name is %q", got)
	}
	if !slices.Contains(dns.asked, "203.0.113.1 "+key("eng.example.com", dnsprobe.TypeSOA)) {
		t.Errorf("the other name's server was not asked: %v", dns.asked)
	}
	for _, q := range dns.asked {
		if strings.Contains(q, "dev.example.com") {
			t.Errorf("asked %s", q)
		}
	}
}

// The way to the address counts too, however it is written: a name server
// that is an alias of an excluded name is not asked, also when the answer
// spells that name in capitals with a dot at the end.
func TestAliasOfAnExcludedNameIsNotAsked(t *testing.T) {
	ctx, tenant := context.Background(), shared.NewID()
	direct := dnsposture.Question{Name: "dev.example.com", Type: "SOA", Server: "203.0.113.1"}
	for exclusion, held := range map[string]string{"vpn.example.org": reasonServerExcluded, "*.example.org": reasonServerExcluded, "mail.example.org": ""} {
		dns := &aliasedServer{}
		g := newDirectGuard(ctx, dns, excluding(tenant, "domain", exclusion), tenant, []dnsposture.Set{dnsposture.SetDelegation})
		if _, err := g.Ask(ctx, dnsposture.Question{Name: "a.provider.net", Type: "A"}); err != nil {
			t.Fatal(err)
		}
		_, err := g.Ask(ctx, direct)
		if got := g.heldBack(direct); got != held || (err != nil) != (held != "") || dns.direct != (held == "") {
			t.Errorf("%s excluded: held back %q, error %v, sent %v", exclusion, got, err, dns.direct)
		}
	}
}

// aliasedServer answers that a.provider.net is an alias, and notes whether a
// name server was asked directly.
type aliasedServer struct{ direct bool }

func (a *aliasedServer) Ask(_ context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
	if q.Server != "" {
		a.direct = true
		return dnsposture.Reply{RCode: dnsposture.RCodeNoError}, nil
	}
	return dnsposture.Reply{RCode: dnsposture.RCodeNoError, Records: []dnsposture.Record{
		{Name: q.Name, Type: "CNAME", Data: "VPN.Example.ORG."}, {Name: "VPN.Example.ORG.", Type: "A", Data: "203.0.113.1"},
	}}, nil
}
