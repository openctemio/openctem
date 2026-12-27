package easm

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/contract/dnsposture"

	"github.com/openctemio/openctem/server/internal/app/easmdns"
	"github.com/openctemio/openctem/server/pkg/dnsprobe"
	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/lookalike"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type fakeLookalikeStore struct {
	owns    bool
	watches map[string]*lookalike.Watch
	cands   map[string]*lookalike.CandidateRecord
}

func newFakeLookalikeStore() *fakeLookalikeStore {
	return &fakeLookalikeStore{owns: true, watches: map[string]*lookalike.Watch{}, cands: map[string]*lookalike.CandidateRecord{}}
}

func (f *fakeLookalikeStore) OwnsRoot(context.Context, shared.ID, string) (bool, error) {
	return f.owns, nil
}
func (f *fakeLookalikeStore) ListWatches(context.Context, shared.ID) ([]lookalike.Watch, error) {
	out := []lookalike.Watch{}
	for _, w := range f.watches {
		out = append(out, *w)
	}
	return out, nil
}
func (f *fakeLookalikeStore) GetWatch(_ context.Context, _ shared.ID, id string) (*lookalike.Watch, error) {
	if w, ok := f.watches[id]; ok {
		c := *w
		return &c, nil
	}
	return nil, shared.ErrNotFound
}
func (f *fakeLookalikeStore) CreateWatch(_ context.Context, _ shared.ID, domain string, techs []lookalike.Technique, maxN int, _ *shared.ID) (*lookalike.Watch, error) {
	w := &lookalike.Watch{ID: shared.NewID().String(), Domain: domain, Enabled: true, Techniques: techs, MaxCandidates: maxN}
	f.watches[w.ID] = w
	return w, nil
}
func (f *fakeLookalikeStore) UpdateWatch(_ context.Context, _ shared.ID, id string, enabled bool, techs []lookalike.Technique, maxN int) (*lookalike.Watch, error) {
	w := f.watches[id]
	w.Enabled, w.Techniques, w.MaxCandidates, w.GeneratedAt = enabled, techs, maxN, nil
	return w, nil
}
func (f *fakeLookalikeStore) DeleteWatch(_ context.Context, _ shared.ID, id string) error {
	delete(f.watches, id)
	return nil
}
func (f *fakeLookalikeStore) ReplaceCandidates(_ context.Context, _ shared.ID, watchID string, cands []lookalike.Candidate, now time.Time) error {
	f.cands = map[string]*lookalike.CandidateRecord{}
	for _, c := range cands {
		f.cands[c.Domain] = &lookalike.CandidateRecord{WatchID: watchID, Domain: c.Domain, Technique: string(c.Technique), State: "unchecked"}
	}
	f.watches[watchID].GeneratedAt = &now
	return nil
}
func (f *fakeLookalikeStore) DueCandidates(_ context.Context, _ shared.ID, _ string, _, _ time.Time, limit int) ([]lookalike.CandidateRecord, error) {
	out := []lookalike.CandidateRecord{}
	for _, c := range f.cands {
		if len(out) < limit {
			out = append(out, *c)
		}
	}
	return out, nil
}
func (f *fakeLookalikeStore) SaveObservation(_ context.Context, _ shared.ID, _, domain string, o lookalike.Observation, _ bool, now time.Time) error {
	c := f.cands[domain]
	c.State = "unregistered"
	if o.Registered {
		c.State = "registered"
	}
	c.HasA, c.HasMX, c.CTCerts, c.LastCheckedAt = o.HasA, o.HasMX, o.CTCerts, &now
	return nil
}
func (f *fakeLookalikeStore) Registered(context.Context, shared.ID, string, int) ([]lookalike.CandidateRecord, error) {
	out := []lookalike.CandidateRecord{}
	for _, c := range f.cands {
		if c.State == "registered" {
			out = append(out, *c)
		}
	}
	return out, nil
}
func (f *fakeLookalikeStore) RootAsset(context.Context, shared.ID, string) (*shared.ID, error) {
	return nil, nil
}
func (f *fakeLookalikeStore) TenantsWithWatches(context.Context) ([]shared.ID, error) {
	return []shared.ID{shared.NewID()}, nil
}

// fakeZone answers NS/A/MX for registered names, NXDOMAIN otherwise.
type fakeZone struct {
	registered map[string]bool
	mx         map[string]bool
	fail       map[string]bool
	failType   map[dnsprobe.Type]bool // the resolver fails for these questions
	asked      []string
	jobs       int
	err        error // no collection at all
	cut        bool  // only the first answer of each collection
}

// Collect collects over the zone, as the platform does over its resolver.
func (z *fakeZone) Collect(ctx context.Context, _ shared.ID, in dnsposture.Input) (dnsposture.Output, error) {
	z.jobs++
	if z.err != nil {
		return dnsposture.Output{}, z.err
	}
	out, err := dnsposture.Collect(ctx, z, in, dnsposture.Options{})
	if z.cut && err == nil {
		out.Answers, out.Sets[0].Complete, out.Sets[0].Reason = out.Answers[:1], false, dnsposture.StopTime
	}
	return out, err
}

// Ask implements dnsposture.Asker.
func (z *fakeZone) Ask(ctx context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
	a, err := z.Query(ctx, q.Name, map[string]dnsprobe.Type{"NS": dnsprobe.TypeNS, "A": dnsprobe.TypeA, "AAAA": dnsprobe.TypeAAAA, "MX": dnsprobe.TypeMX}[q.Type])
	if err != nil {
		return dnsposture.Reply{}, dnsposture.ErrTimeout
	}
	rep := dnsposture.Reply{RCode: dnsposture.RCodeNoError}
	if a.RCode == dnsprobe.RCodeNXDomain {
		rep.RCode = dnsposture.RCodeNXDomain
	}
	for _, r := range a.Records {
		data := r.Value
		if q.Type == "MX" {
			data = "10 " + data
		}
		rep.Records = append(rep.Records, dnsposture.Record{Name: r.Name, Type: q.Type, Data: data})
	}
	return rep, nil
}

func (z *fakeZone) Query(_ context.Context, name string, t dnsprobe.Type) (dnsprobe.Answer, error) {
	z.asked = append(z.asked, name)
	if z.fail[name] {
		return dnsprobe.Answer{}, dnsprobe.ErrTimeout
	}
	if z.registered[name] && z.failType[t] {
		return dnsprobe.Answer{}, dnsprobe.ErrTimeout
	}
	if !z.registered[name] {
		return dnsprobe.Answer{RCode: dnsprobe.RCodeNXDomain}, nil
	}
	a := dnsprobe.Answer{RCode: dnsprobe.RCodeSuccess}
	switch t {
	case dnsprobe.TypeNS:
		a.Records = []dnsprobe.Record{{Name: name, Type: dnsprobe.TypeNS, Value: "ns1.parking.example"}}
	case dnsprobe.TypeA:
		a.Records = []dnsprobe.Record{{Name: name, Type: dnsprobe.TypeA, Value: "203.0.113.5"}}
	case dnsprobe.TypeMX:
		if z.mx[name] {
			a.Records = []dnsprobe.Record{{Name: name, Type: dnsprobe.TypeMX, Value: "mx." + name}}
		}
	}
	return a, nil
}

type fakeCertCount struct{ n int }

func (c fakeCertCount) CountCerts(context.Context, string) (int, error) { return c.n, nil }

type fakeLookalikeExposures struct{ events []*exposuredom.ExposureEvent }

func (f *fakeLookalikeExposures) BulkUpsert(_ context.Context, ev []*exposuredom.ExposureEvent) error {
	f.events = append(f.events, ev...)
	return nil
}

type fakeLookalikeResolver struct{ fps []string }

func (f *fakeLookalikeResolver) ResolveAuto(_ context.Context, _ shared.ID, source string, fps []string, _ string) (int, error) {
	if source != LookalikeSource {
		return 0, errors.New("wrong source")
	}
	f.fps = append(f.fps, fps...)
	return len(fps), nil
}

func TestLookalikeService(t *testing.T) {
	ctx := context.Background()
	tid := shared.NewID()

	t.Run("a watch needs one of the organization's root domains", func(t *testing.T) {
		store := newFakeLookalikeStore()
		svc := NewLookalikeService(store, nil, nil, nil, nil, nil)
		store.owns = false
		if _, err := svc.CreateWatch(ctx, tid, nil, "example.com", nil, 0); !errors.Is(err, ErrNotOwnRoot) {
			t.Fatalf("someone else's domain: %v", err)
		}
		store.owns = true
		for _, bad := range []string{"www.example.com", "co.uk"} {
			if _, err := svc.CreateWatch(ctx, tid, nil, bad, nil, 0); !errors.Is(err, shared.ErrValidation) {
				t.Errorf("%s accepted: %v", bad, err)
			}
		}
		if _, err := svc.CreateWatch(ctx, tid, nil, "example.com", []string{"nope"}, 0); !errors.Is(err, shared.ErrValidation) {
			t.Fatal("unknown technique accepted")
		}
		if _, err := svc.CreateWatch(ctx, tid, nil, "example.com", nil, 5000); !errors.Is(err, shared.ErrValidation) {
			t.Fatal("oversized cap accepted")
		}
		w, err := svc.CreateWatch(ctx, tid, nil, "Example.com", []string{"tld"}, 50)
		if err != nil || w.Domain != "example.com" || w.GeneratedAt == nil || len(store.cands) == 0 {
			t.Fatalf("create: %v %+v %d", err, w, len(store.cands))
		}
	})

	t.Run("registered lookalikes become exposures, gone ones are resolved", func(t *testing.T) {
		store := newFakeLookalikeStore()
		zone := &fakeZone{registered: map[string]bool{"example.net": true, "example.org": true}, mx: map[string]bool{"example.net": true},
			fail: map[string]bool{"example.io": true}}
		ex, res := &fakeLookalikeExposures{}, &fakeLookalikeResolver{}
		svc := NewLookalikeService(store, zone, fakeCertCount{n: 2}, ex, res, nil)
		w, err := svc.CreateWatch(ctx, tid, nil, "example.com", []string{"tld"}, 30)
		if err != nil {
			t.Fatal(err)
		}
		n, err := svc.RunTenant(ctx, tid)
		if err != nil || n == 0 {
			t.Fatalf("run: %v %d", err, n)
		}
		if len(ex.events) != 2 {
			t.Fatalf("exposures: %d", len(ex.events))
		}
		sev := map[string]string{}
		for _, e := range ex.events {
			if e.EventType() != exposuredom.EventTypeLookalikeDomain || e.Source() != LookalikeSource {
				t.Fatalf("event: %s %s", e.EventType(), e.Source())
			}
			sev[e.Details()["domain"].(string)] = string(e.Severity())
		}
		if sev["example.net"] != "medium" || sev["example.org"] != "medium" { // MX; A with certificates
			t.Fatalf("severity: %v", sev)
		}
		if store.cands["example.io"].State != "unchecked" {
			t.Fatal("a resolver failure concluded something")
		}
		// No candidate host is ever asked: only the resolver.
		for _, name := range zone.asked {
			if name == "example.com" {
				t.Fatal("the watched root was queried as a candidate")
			}
		}
		// example.org lapses.
		delete(zone.registered, "example.org")
		if _, err := svc.RunTenant(ctx, tid); err != nil {
			t.Fatal(err)
		}
		if len(res.fps) != 1 || res.fps[0] != lookalikeFingerprint(tid, "example.org") {
			t.Fatalf("resolved: %v", res.fps)
		}
		// Deleting the watch resolves the rest.
		if err := svc.DeleteWatch(ctx, tid, w.ID); err != nil {
			t.Fatal(err)
		}
		if len(res.fps) != 2 {
			t.Fatalf("after delete: %v", res.fps)
		}
	})

	t.Run("a disabled watch is not checked", func(t *testing.T) {
		store := newFakeLookalikeStore()
		zone := &fakeZone{}
		svc := NewLookalikeService(store, zone, nil, nil, nil, nil)
		w, _ := svc.CreateWatch(ctx, tid, nil, "example.com", []string{"tld"}, 20)
		if _, err := svc.UpdateWatch(ctx, tid, w.ID, false, []string{"tld"}, 20); err != nil {
			t.Fatal(err)
		}
		if n, _ := svc.RunTenant(ctx, tid); n != 0 || len(zone.asked) != 0 {
			t.Fatalf("disabled watch checked: %d", n)
		}
	})
}

func TestObservationSeverity(t *testing.T) {
	cases := []struct {
		o    lookalike.Observation
		want string
	}{
		{lookalike.Observation{Registered: true}, "low"},
		{lookalike.Observation{Registered: true, HasA: true}, "low"},
		{lookalike.Observation{Registered: true, HasA: true, CTCerts: 1}, "medium"},
		{lookalike.Observation{Registered: true, HasMX: true}, "medium"},
	}
	for _, c := range cases {
		if got := c.o.Severity(); got != c.want {
			t.Errorf("%+v: %s, want %s", c.o, got, c.want)
		}
	}
}

type lookalikeSettings struct {
	off bool
	err error
}

func (s lookalikeSettings) GetEASMSettings(context.Context, string) (*tenant.EASMSettings, error) {
	return &tenant.EASMSettings{LookalikeCTDisabled: s.off}, s.err
}

type countingCT struct{ calls *int }

func (c countingCT) CountCerts(context.Context, string) (int, error) {
	*c.calls++
	return 1, nil
}

// The organization's opt-out (and an unreadable setting) sends no name to
// crt.sh; the DNS checks still run.
func TestLookalikeCTOptOut(t *testing.T) {
	ctx := context.Background()
	tid := shared.NewID()
	for _, st := range []lookalikeSettings{{off: true}, {err: errors.New("db down")}} {
		calls := 0
		store := newFakeLookalikeStore()
		zone := &fakeZone{registered: map[string]bool{"example.net": true}}
		ex := &fakeLookalikeExposures{}
		svc := NewLookalikeService(store, zone, countingCT{&calls}, ex, nil, nil)
		svc.SetSettings(st)
		if _, err := svc.CreateWatch(ctx, tid, nil, "example.com", []string{"tld"}, 30); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.RunTenant(ctx, tid); err != nil {
			t.Fatal(err)
		}
		if calls != 0 || len(ex.events) != 1 {
			t.Fatalf("%+v: crt.sh called %d times, %d exposures", st, calls, len(ex.events))
		}
	}
}

// While the sensor cannot answer, the run ends at once: no candidate is marked
// as checked and none is taken for gone.
func TestLookalikesWaitForTheSensor(t *testing.T) {
	ctx, tid := context.Background(), shared.NewID()
	store := newFakeLookalikeStore()
	zone := &fakeZone{registered: map[string]bool{"example.net": true}}
	ex, res := &fakeLookalikeExposures{}, &fakeLookalikeResolver{}
	svc := NewLookalikeService(store, zone, nil, ex, res, nil)
	if _, err := svc.CreateWatch(ctx, tid, nil, "example.com", []string{"tld"}, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunTenant(ctx, tid); err != nil || len(ex.events) != 1 {
		t.Fatalf("%v, %d exposures", err, len(ex.events))
	}
	zone.err, zone.jobs = &easmdns.WaitingError{Reason: easmdns.WaitNoSensor}, 0
	if n, err := svc.RunTenant(ctx, tid); err != nil || n != 0 || zone.jobs != 1 || len(res.fps) != 0 {
		t.Fatalf("waiting: checked %d in %d jobs, %v, resolved %v", n, zone.jobs, err, res.fps)
	}
}

// A collection that was cut decides nothing about its candidate: "no mail
// server found" would lower the severity of one that has one.
func TestCutLookalikeCollectionDecidesNothing(t *testing.T) {
	ctx, tid := context.Background(), shared.NewID()
	store := newFakeLookalikeStore()
	zone := &fakeZone{registered: map[string]bool{"example.net": true}, mx: map[string]bool{"example.net": true}, cut: true}
	ex := &fakeLookalikeExposures{}
	svc := NewLookalikeService(store, zone, nil, ex, nil, nil)
	if _, err := svc.CreateWatch(ctx, tid, nil, "example.com", []string{"tld"}, 30); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.RunTenant(ctx, tid); err != nil || n != 0 || len(ex.events) != 0 {
		t.Fatalf("checked %d, %v, %d exposures", n, err, len(ex.events))
	}
}

// The collection is whole, but one of its questions got no answer. That is not
// "no mail server": the last known answer stays, so the severity does not
// drop. A look-alike seen for the first time is still reported, or its owner
// could hide it with a zone that fails for one type.
func TestFailedLookalikeQuestionKeepsTheLastAnswer(t *testing.T) {
	ctx, tid := context.Background(), shared.NewID()
	for name, fail := range map[string][]dnsprobe.Type{"mail": {dnsprobe.TypeMX}, "address": {dnsprobe.TypeA, dnsprobe.TypeAAAA}} {
		t.Run(name, func(t *testing.T) {
			store := newFakeLookalikeStore()
			zone := &fakeZone{registered: map[string]bool{"example.net": true}, mx: map[string]bool{"example.net": true}, failType: map[dnsprobe.Type]bool{}}
			ex := &fakeLookalikeExposures{}
			svc := NewLookalikeService(store, zone, nil, ex, nil, nil)
			if _, err := svc.CreateWatch(ctx, tid, nil, "example.com", []string{"tld"}, 30); err != nil {
				t.Fatal(err)
			}
			run := func() *lookalike.CandidateRecord {
				t.Helper()
				if _, err := svc.RunTenant(ctx, tid); err != nil {
					t.Fatal(err)
				}
				return store.cands["example.net"]
			}
			for _, typ := range fail {
				zone.failType[typ] = true
			}
			if c := run(); c.State != "registered" || len(ex.events) != 1 {
				t.Fatalf("first seen with a failed question: %+v, %d exposures", c, len(ex.events))
			}
			clear(zone.failType)
			if c := run(); !c.HasA || !c.HasMX {
				t.Fatalf("all answered: %+v", c)
			}
			for _, typ := range fail {
				zone.failType[typ] = true
			}
			c := run()
			if last := ex.events[len(ex.events)-1]; !c.HasA || !c.HasMX || last.Severity() != exposuredom.SeverityMedium {
				t.Fatalf("after a failed question: %+v, severity %s", c, last.Severity())
			}
		})
	}
}
