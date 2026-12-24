package easmdns

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/contract/addrscope"
	"github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/contract/dnsposture/zones"

	"github.com/openctemio/openctem/server/pkg/dnsprobe"
	"github.com/openctemio/openctem/server/pkg/dnsprobe/dnstest"
	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// collectOver collects the answers about one name through a's answers.
func collectOver(t *testing.T, a dnsposture.Asker, in dnsposture.Input) *collectedAnswers {
	t.Helper()
	out, err := Direct{DNS: a, Exclusions: noExclusions}.Collect(context.Background(), shared.NewID(), in)
	if err != nil {
		t.Fatal(err)
	}
	return newCollectedAnswers(out)
}

// scriptedAsker asks a scriptedDNS the collector's questions.
type scriptedAsker struct{ s *scriptedDNS }

func (a scriptedAsker) Ask(ctx context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
	typ := map[string]dnsprobe.Type{"A": dnsprobe.TypeA, "NS": dnsprobe.TypeNS, "SOA": dnsprobe.TypeSOA}[q.Type]
	var (
		ans dnsprobe.Answer
		err error
	)
	if q.Server != "" {
		ans, err = a.s.QueryServer(ctx, q.Server, q.Name, typ)
	} else {
		ans, err = a.s.Query(ctx, q.Name, typ)
	}
	if errors.Is(err, dnsprobe.ErrTimeout) {
		return dnsposture.Reply{}, dnsposture.ErrTimeout
	}
	rep := dnsposture.Reply{Authoritative: ans.Authoritative, RCode: map[dnsprobe.RCode]string{
		dnsprobe.RCodeSuccess: "NOERROR", dnsprobe.RCodeNXDomain: "NXDOMAIN", dnsprobe.RCodeServFail: "SERVFAIL", dnsprobe.RCodeRefused: "REFUSED"}[ans.RCode]}
	text := func(in []dnsprobe.Record) (out []dnsposture.Record) {
		for _, r := range in {
			out = append(out, dnsposture.Record{Name: r.Name, Type: strings.TrimPrefix(r.Type.String(), "Type"), Data: r.Value})
		}
		return out
	}
	rep.Records, rep.Authority = text(ans.Records), text(ans.Authority)
	return rep, err
}

func sameDangling(t *testing.T, name string, live, read Querier) {
	t.Helper()
	ctx := context.Background()
	want, werr := checkDangling(ctx, live, name)
	got, gerr := checkDangling(ctx, read, name)
	if !reflect.DeepEqual(got, want) || (gerr == nil) != (werr == nil) {
		t.Errorf("%s:\ncollected %+v (%v)\nlive      %+v (%v)", name, got, gerr, want, werr)
	}
	target := Target{AssetID: shared.NewID(), Name: name}
	tenant := shared.NewID()
	for _, typ := range []exposuredom.EventType{exposuredom.EventTypeDanglingCNAME, exposuredom.EventTypeDanglingNS} {
		a, _ := danglingEvent(tenant, target, typ, want)
		b, _ := danglingEvent(tenant, target, typ, got)
		if a.Fingerprint() != b.Fingerprint() || a.Severity() != b.Severity() || !reflect.DeepEqual(a.Details(), b.Details()) {
			t.Errorf("%s: %s differs: %v / %v", name, typ, a.Details(), b.Details())
		}
	}
}

// One set of rules, one result: every zone the tests of the checks use is
// judged live, as the checks did, and from the answers a collection returned.
func TestCollectedAnswersJudgeTheSame(t *testing.T) {
	ctx := context.Background()
	t.Run("dangling names", func(t *testing.T) {
		zone := danglingZone()
		q := fakeDNS(t, zone)
		for _, name := range slices.Sorted(maps.Keys(zone)) {
			sameDangling(t, name, q, collectOver(t, q.(dnsposture.Asker), dnsposture.Input{Domain: "example.com", Names: []string{name}, Sets: []dnsposture.Set{dnsposture.SetDelegation}}))
		}
		sameDangling(t, "nothing.acme.example.com", q, collectOver(t, q.(dnsposture.Asker), dnsposture.Input{Domain: "example.com", Names: []string{"nothing.acme.example.com"}, Sets: []dnsposture.Set{dnsposture.SetDelegation}}))
	})
	t.Run("lame delegations", func(t *testing.T) {
		private := world(map[string]authReply{}, nil)
		private.recursive[key("a.provider.net", dnsprobe.TypeA)] = aRec("a.provider.net", "10.0.0.53")
		private.recursive[key("b.provider.net", dnsprobe.TypeA)] = aRec("b.provider.net", "169.254.169.254")
		mixed := world(nil, map[string]authReply{})
		mixed.recursive[key("a.provider.net", dnsprobe.TypeA)] = aRec("a.provider.net", "10.0.0.53")
		parent := world(map[string]authReply{}, nil)
		parent.recursive[key("ns1.example.com", dnsprobe.TypeA)] = aRec("ns1.example.com", "10.0.0.2")
		for name, s := range map[string]*scriptedDNS{
			"private parent": parent,
			"nobody serves":  world(map[string]authReply{}, nil), "one serves": world(soaOK, map[string]authReply{}), "both serve": world(soaOK, soaOK),
			"private servers": private, "one private server": mixed,
		} {
			t.Run(name, func(t *testing.T) {
				sameDangling(t, "dev.example.com", s, collectOver(t, scriptedAsker{s}, dnsposture.Input{Domain: "example.com", Names: []string{"dev.example.com"}, Sets: []dnsposture.Set{dnsposture.SetDelegation}}))
			})
		}
	})
	t.Run("mail", func(t *testing.T) {
		q := fakeDNS(t, emailZone())
		for _, d := range []string{"good.com", "parked.com", "bare.com", "weak.com", "open.com", "two.com", "many.com", "loop.com", "broken.com", "missing.com"} {
			want, werr := checkEmail(ctx, q, d)
			got, gerr := checkEmail(ctx, collectOver(t, q.(dnsposture.Asker), dnsposture.Input{Domain: d, Sets: []dnsposture.Set{dnsposture.SetEmail}}), d)
			if !reflect.DeepEqual(got, want) || (gerr == nil) != (werr == nil) {
				t.Errorf("%s:\ncollected %+v (%v)\nlive      %+v (%v)", d, got, gerr, want, werr)
			}
		}
	})
	// The zones the contract records for every implementation.
	for _, z := range zones.All() {
		// Not in this table: a zone whose resolver stops answering. Its
		// collection is cut, and concludes less than a live check on purpose
		// (TestCutCollectionConcludesNothing).
		if len(z.Incomplete) > 0 {
			continue
		}
		t.Run("recorded "+z.Name, func(t *testing.T) {
			read, live := collectOver(t, &zones.Asker{Zone: z}, z.Input), liveZone{&zones.Asker{Zone: z}}
			if slices.Contains(z.Input.Sets, dnsposture.SetDelegation) {
				for _, n := range z.Input.Names {
					sameDangling(t, n, live, read)
				}
			}
			if slices.Contains(z.Input.Sets, dnsposture.SetEmail) {
				want, werr := checkEmail(ctx, live, z.Input.Domain)
				got, gerr := checkEmail(ctx, read, z.Input.Domain)
				if !reflect.DeepEqual(got, want) || (gerr == nil) != (werr == nil) {
					t.Errorf("collected %+v (%v)\nlive      %+v (%v)", got, gerr, want, werr)
				}
			}
		})
	}
}

// liveZone answers the rules' own questions from a recorded zone.
type liveZone struct{ a *zones.Asker }

func (l liveZone) Query(ctx context.Context, name string, t dnsprobe.Type) (dnsprobe.Answer, error) {
	return l.ask(ctx, dnsposture.Question{Name: name, Type: typeName(t)})
}

func (l liveZone) QueryServer(ctx context.Context, ip, name string, t dnsprobe.Type) (dnsprobe.Answer, error) {
	if a, err := netip.ParseAddr(ip); err != nil || addrscope.IsInternal(a) {
		return dnsprobe.Answer{}, dnsprobe.ErrServerNotAllowed
	}
	return l.ask(ctx, dnsposture.Question{Name: name, Type: typeName(t), Server: ip})
}

func (l liveZone) ask(ctx context.Context, q dnsposture.Question) (dnsprobe.Answer, error) {
	rep, err := l.a.Ask(ctx, q)
	if err != nil {
		return dnsprobe.Answer{}, err
	}
	return answerOf(dnsposture.Answer{Question: q, State: dnsposture.StateAnswered, RCode: rep.RCode, Authoritative: rep.Authoritative, Records: rep.Records, Authority: rep.Authority})
}

// What the answers do not hold is not known; it is never "no record".
func TestMissingAnswerIsNotNoRecord(t *testing.T) {
	q := fakeDNS(t, emailZone()).(dnsposture.Asker)
	full, err := Direct{DNS: q}.Collect(context.Background(), shared.NewID(), dnsposture.Input{Domain: "good.com", Sets: []dnsposture.Set{dnsposture.SetEmail}})
	if err != nil || len(full.Answers) < 5 {
		t.Fatalf("%d answers %v", len(full.Answers), err)
	}
	for i := range full.Answers {
		out := full
		out.Answers = slices.Delete(slices.Clone(full.Answers), i, i+1)
		if p, err := checkEmail(context.Background(), newCollectedAnswers(out), "good.com"); err == nil {
			t.Errorf("without %s: judged %+v", full.Answers[i].Question, p.Issues)
		}
	}
	for _, reason := range []string{dnsposture.ReasonTimeout, dnsposture.ReasonMalformed, dnsposture.ReasonTooLarge, dnsposture.ReasonNetwork} {
		out := full
		out.Answers = slices.Clone(full.Answers)
		out.Answers[0] = dnsposture.Answer{Question: full.Answers[0].Question, State: dnsposture.StateFailed, Reason: reason}
		if _, err := checkEmail(context.Background(), newCollectedAnswers(out), "good.com"); err == nil {
			t.Errorf("a failed question (%s) was read as an answer", reason)
		}
	}
}

// fakeCollector returns prepared outputs and records what it was asked.
type fakeCollector struct {
	asked []dnsposture.Input
	out   func(in dnsposture.Input) (dnsposture.Output, error)
}

func (f *fakeCollector) Collect(_ context.Context, _ shared.ID, in dnsposture.Input) (dnsposture.Output, error) {
	f.asked = append(f.asked, in)
	return f.out(in)
}

func answered(name, typ, rcode string, recs ...dnsposture.Record) dnsposture.Answer {
	return dnsposture.Answer{Question: dnsposture.Question{Name: name, Type: typ}, State: dnsposture.StateAnswered, RCode: rcode, Records: recs}
}

// Names are asked per domain, at most 50 at a time; a job never holds a name
// of another domain.
func TestNamesAreAskedPerDomain(t *testing.T) {
	var targets []Target
	for i := range 120 {
		targets = append(targets, Target{AssetID: shared.NewID(), Name: fmt.Sprintf("h%d.example.com", i)})
	}
	targets = slices.Insert(targets, 60, Target{AssetID: shared.NewID(), Name: "shop.example.co.uk"}, Target{AssetID: shared.NewID(), Name: "db.corp.internal"})
	store := newMemStore(targets...)
	f := &fakeCollector{out: func(in dnsposture.Input) (dnsposture.Output, error) {
		out := dnsposture.Output{Domain: in.Domain, Sets: []dnsposture.SetStatus{{Set: dnsposture.SetDelegation, Complete: true}}}
		for _, n := range in.Names {
			out.Answers = append(out.Answers, answered(n, "A", "NXDOMAIN"), answered(n, "NS", "NXDOMAIN"))
		}
		return out, nil
	}}
	svc := NewService(f, store, store, logger.NewNop())
	res, err := svc.MonitorTenant(context.Background(), shared.NewID())
	if err != nil || res.Checked != 122 || res.Unknown != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	var jobs []string
	for _, in := range f.asked {
		jobs = append(jobs, fmt.Sprintf("%s %d", in.Domain, len(in.Names)))
		if _, err := dnsposture.CheckInput(in); err != nil {
			t.Errorf("%s: %v", in.Domain, err)
		}
	}
	if want := []string{"example.com 50", "example.com 50", "example.co.uk 1", "corp.internal 1", "example.com 20"}; !slices.Equal(jobs, want) {
		t.Fatalf("jobs %v, want %v", jobs, want)
	}
}

// The e-mail check looks at registered domains: nothing is asked for a name
// below one.
func TestEmailAsksRegisteredDomainsOnly(t *testing.T) {
	sub := Target{AssetID: shared.NewID(), Name: "mail.example.com"}
	store := newMemStore(sub, Target{AssetID: shared.NewID(), Name: "example.net"})
	f := &fakeCollector{out: func(in dnsposture.Input) (dnsposture.Output, error) {
		return dnsposture.Output{Domain: in.Domain, Sets: []dnsposture.SetStatus{{Set: dnsposture.SetEmail, Complete: true}}}, nil
	}}
	if _, err := NewService(f, store, store, logger.NewNop()).MonitorEmail(context.Background(), shared.NewID()); err != nil {
		t.Fatal(err)
	}
	if len(f.asked) != 1 || f.asked[0].Domain != "example.net" || store.states[sub.AssetID.String()+"|email"] != "skipped_not_registrable" {
		t.Fatalf("asked %v states %v", f.asked, store.states)
	}
}

// A collection that was cut decides nothing about a name it did not finish:
// such a name keeps its exposure, and one it did not reach stays first in
// line.
func TestCutCollectionConcludesNothing(t *testing.T) {
	done, half, never := Target{AssetID: shared.NewID(), Name: "a.example.com"}, Target{AssetID: shared.NewID(), Name: "b.example.com"}, Target{AssetID: shared.NewID(), Name: "c.example.com"}
	store := newMemStore(done, half, never)
	cname := dnsposture.Record{Name: "b.example.com", Type: "CNAME", Data: "shop.gone-domain.com"}
	f := &fakeCollector{out: func(in dnsposture.Input) (dnsposture.Output, error) {
		return dnsposture.Output{Domain: in.Domain, Sets: []dnsposture.SetStatus{{Set: dnsposture.SetDelegation, Reason: dnsposture.StopTime}}, Answers: []dnsposture.Answer{
			answered("a.example.com", "A", "NXDOMAIN"), answered("a.example.com", "NS", "NXDOMAIN"),
			answered("b.example.com", "A", "NXDOMAIN", cname), // whether gone-domain.com is registered was not asked any more
		}}, nil
	}}
	svc := NewService(f, store, store, logger.NewNop())
	res, err := svc.MonitorTenant(context.Background(), shared.NewID())
	if err != nil || res.Checked != 2 || res.Unknown != 1 || len(store.exposure) != 0 {
		t.Fatalf("%+v %v exposures %d", res, err, len(store.exposure))
	}
	if store.states[done.AssetID.String()+"|dangling"] != OutcomeOK || store.states[half.AssetID.String()+"|dangling"] != OutcomeUnknown {
		t.Fatalf("states %v", store.states)
	}
	if _, saved := store.states[never.AssetID.String()+"|dangling"]; saved {
		t.Fatal("a name that was not reached is marked as checked")
	}
}

// A wildcard record is checked through a name it answers for: the contract
// takes host names only.
func TestWildcardRecordIsStillChecked(t *testing.T) {
	wild := Target{AssetID: shared.NewID(), Name: "*.example.com"}
	store := newMemStore(wild)
	f := &fakeCollector{out: func(in dnsposture.Input) (dnsposture.Output, error) {
		n := in.Names[0]
		return dnsposture.Output{Domain: in.Domain, Sets: []dnsposture.SetStatus{{Set: dnsposture.SetDelegation, Complete: true}}, Answers: []dnsposture.Answer{
			answered(n, "A", "NXDOMAIN", dnsposture.Record{Name: n, Type: "CNAME", Data: "gone.azurewebsites.net"}), answered("azurewebsites.net", "NS", "NOERROR"),
		}}, nil
	}}
	svc := NewService(f, store, store, logger.NewNop())
	if res, err := svc.MonitorTenant(context.Background(), shared.NewID()); err != nil || res.Found != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	for _, e := range store.exposure {
		if e.Title() != "Dangling CNAME: *.example.com" || e.Details()["domain"] != "*.example.com" {
			t.Fatalf("%s %v", e.Title(), e.Details())
		}
	}
	if n := f.asked[0].Names[0]; strings.Contains(n, "*") || !strings.HasSuffix(n, ".example.com") {
		t.Fatalf("asked %s", n)
	}
}

// A name nothing can be asked about, and a collection that fails, decide
// nothing and end no exposure.
func TestNothingAskedNothingDecided(t *testing.T) {
	odd := []Target{{AssetID: shared.NewID(), Name: "localhost"}, {AssetID: shared.NewID(), Name: "co.uk"}, {AssetID: shared.NewID(), Name: "bad name.example.com"}}
	store := newMemStore(append(odd, Target{AssetID: shared.NewID(), Name: "a.example.com"})...)
	f := &fakeCollector{out: func(dnsposture.Input) (dnsposture.Output, error) { return dnsposture.Output{}, errors.New("no sensor") }}
	svc := NewService(f, store, store, logger.NewNop())
	res, err := svc.MonitorTenant(context.Background(), shared.NewID())
	if err != nil || res.Checked != 4 || res.Unknown != 4 || len(f.asked) != 1 || len(store.exposure) != 0 {
		t.Fatalf("%+v %v asked %v", res, err, f.asked)
	}
}

// A lame delegation found earlier whose name servers have private addresses
// now is not checked any more, and says so: the exposure stays open, it does
// not disappear as if it were fixed.
func TestPrivateNameServerKeepsTheExposure(t *testing.T) {
	name := Target{AssetID: shared.NewID(), Name: "dev.example.com"}
	store := newMemStore(name)
	dns := world(map[string]authReply{}, map[string]authReply{})
	svc := NewService(Direct{DNS: scriptedAsker{dns}, Exclusions: noExclusions}, store, store, logger.NewNop())
	ctx, tenant := context.Background(), shared.NewID()
	if res, err := svc.MonitorTenant(ctx, tenant); err != nil || res.Found != 1 {
		t.Fatalf("first run %+v %v", res, err)
	}
	dns.recursive[key("a.provider.net", dnsprobe.TypeA)] = aRec("a.provider.net", "10.0.0.53")
	dns.recursive[key("b.provider.net", dnsprobe.TypeA)] = aRec("b.provider.net", "10.0.0.54")
	res, err := svc.MonitorTenant(ctx, tenant)
	if err != nil || res.Unknown != 1 || res.Resolved != 0 || res.Found != 0 {
		t.Fatalf("second run %+v %v", res, err)
	}
	for fp := range store.exposure {
		if store.state[fp] != "active" {
			t.Errorf("exposure is %s", store.state[fp])
		}
	}
	k := name.AssetID.String() + "|dangling"
	if store.states[k] != OutcomePrivateServer || store.errs[k] != "a.provider.net, b.provider.net" {
		t.Fatalf("outcome %q error %q", store.states[k], store.errs[k])
	}
}

// A name server is named, its private address is not: a zone whose delegation
// points at an internal host leaves no address in anything the check stores.
func TestPrivateNameServerIsNamedWithoutItsAddress(t *testing.T) {
	name := Target{AssetID: shared.NewID(), Name: "dev.example.com"}
	private := []string{"10.0.0.53", "172.16.4.9", "192.168.1.53", "100.64.0.7", "169.254.169.254", "127.0.0.1"}
	for _, ip := range private {
		for what, dns := range map[string]*scriptedDNS{"own servers": world(map[string]authReply{}, map[string]authReply{}), "parent's servers": world(map[string]authReply{}, nil)} {
			if what == "own servers" {
				dns.recursive[key("a.provider.net", dnsprobe.TypeA)] = aRec("a.provider.net", ip)
				dns.recursive[key("b.provider.net", dnsprobe.TypeA)] = aRec("b.provider.net", ip)
			} else {
				dns.recursive[key("ns1.example.com", dnsprobe.TypeA)] = aRec("ns1.example.com", ip)
			}
			store := newMemStore(name)
			if _, err := NewService(Direct{DNS: scriptedAsker{dns}, Exclusions: noExclusions}, store, store, logger.NewNop()).MonitorTenant(context.Background(), shared.NewID()); err != nil {
				t.Fatal(err)
			}
			k := name.AssetID.String() + "|dangling"
			if store.states[k] != OutcomePrivateServer || store.errs[k] == "" || strings.Contains(store.errs[k], ip) {
				t.Errorf("%s at %s: outcome %q, stored %q", what, ip, store.states[k], store.errs[k])
			}
			for _, e := range store.exposure {
				if strings.Contains(fmt.Sprint(e.Title(), e.Description(), e.Details()), ip) {
					t.Errorf("%s at %s: in exposure %v", what, ip, e.Details())
				}
			}
		}
	}
}

// A delegation with more name servers than a collection looks at is not
// called healthy, and not called wholly missing.
func TestManyNameServers(t *testing.T) {
	servers := make([]string, 0, 10)
	for i := range 10 {
		servers = append(servers, fmt.Sprintf("ns%d.example.net", i))
	}
	zone := map[string]dnstest.Entry{"big.example.com": {NS: servers}}
	for _, s := range servers {
		zone[s] = dnstest.Entry{A: []string{"192.0.2.53"}}
	}
	judge := func() Dangling {
		q := fakeDNS(t, zone).(dnsposture.Asker)
		d, _ := checkDangling(context.Background(), collectOver(t, q, dnsposture.Input{Domain: "example.com", Names: []string{"big.example.com"}, Sets: []dnsposture.Set{dnsposture.SetDelegation}}), "big.example.com")
		return d
	}
	if d := judge(); d.Outcome != OutcomeUnknown {
		t.Errorf("eight of ten exist: %+v", d)
	}
	for _, s := range servers {
		delete(zone, s)
	}
	if d := judge(); d.Outcome != OutcomeDanglingNS || d.Severity != exposuredom.SeverityLow || len(d.Missing) != 8 || d.Total != 10 {
		t.Errorf("eight of ten missing: %+v", d)
	}
}
