package domainexpiry

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type memStore struct {
	regs   []Registration
	events map[string]*exposuredom.ExposureEvent
	state  map[string]string // active, auto-resolved, or what a person decided
	sooner []shared.ID
	links  map[string]shared.ID
	locked bool
}

func (m *memStore) Registrations(context.Context, shared.ID, time.Time) ([]Registration, error) {
	return m.regs, nil
}

func (m *memStore) OpenExposures(context.Context, shared.ID) ([]OpenExposure, error) {
	var out []OpenExposure
	for fp, e := range m.events {
		if m.state[fp] == "active" {
			out = append(out, OpenExposure{Fingerprint: fp, Domain: e.Details()["domain"].(string)})
		}
	}
	return out, nil
}

func (m *memStore) BulkUpsert(_ context.Context, evs []*exposuredom.ExposureEvent) error {
	for _, e := range evs {
		if _, ok := m.state[e.Fingerprint()]; !ok {
			m.state[e.Fingerprint()] = "active"
		}
		m.events[e.Fingerprint()] = e
	}
	return nil
}

func (m *memStore) ResolveAuto(_ context.Context, _ shared.ID, _ string, fps []string, _ string) (int, error) {
	return m.move(fps, "active", "auto-resolved"), nil
}

func (m *memStore) ReopenAuto(_ context.Context, _ shared.ID, _ string, fps []string, _ string) (int, error) {
	return m.move(fps, "auto-resolved", "active"), nil
}

func (m *memStore) move(fps []string, from, to string) int {
	n := 0
	for _, fp := range fps {
		if m.state[fp] == from {
			m.state[fp] = to
			n++
		}
	}
	return n
}

func (m *memStore) RelinkExposures(_ context.Context, _ shared.ID, _ string, links map[string]shared.ID) (int, error) {
	m.links = links
	return 0, nil
}

func (m *memStore) LookUpSooner(_ context.Context, _ shared.ID, ids []shared.ID) error {
	m.sooner = ids
	return nil
}

func (m *memStore) TryLockTenant(context.Context, shared.ID) (func(), bool, error) {
	return func() {}, !m.locked, nil
}

func (m *memStore) open() []*exposuredom.ExposureEvent {
	var out []*exposuredom.ExposureEvent
	for fp, e := range m.events {
		if m.state[fp] == "active" {
			out = append(out, e)
		}
	}
	return out
}

func newTest(regs ...Registration) (*Service, *memStore) {
	m := &memStore{regs: regs, events: map[string]*exposuredom.ExposureEvent{}, state: map[string]string{}}
	s := NewService(m, m, logger.NewNop())
	s.now = func() time.Time { return testNow }
	return s, m
}

func row(name string, date, lookedUp time.Time, statuses ...string) Registration {
	return Registration{AssetID: shared.NewID(), Name: name, ExpiresAt: stamp(date), RegistryExpiresAt: stamp(date),
		LookedUpAt: lookedUp, Statuses: statuses}
}

func run(t *testing.T, s *Service, tenant shared.ID) Result {
	t.Helper()
	res, err := s.CheckTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

const day = 24 * time.Hour

// Expiring, then expired, then renewed: each step replaces the one before.
func TestCheckTenant_Lifecycle(t *testing.T) {
	tenant := shared.NewID()
	r := row("example.com", testNow.Add(10*day), testNow)
	s, m := newTest(r)
	if res := run(t, s, tenant); res.Raised != 1 {
		t.Fatalf("result = %+v", res)
	}
	ev := m.open()[0]
	if ev.EventType() != exposuredom.EventTypeDomainExpiring || ev.Severity() != exposuredom.SeverityMedium ||
		ev.Source() != Source || ev.AssetID() == nil || *ev.AssetID() != r.AssetID || ev.TenantID() != tenant {
		t.Fatalf("event = %+v", ev)
	}
	if d := ev.Details(); d["domain"] != "example.com" || d["expires_on"] != "2027-03-11" {
		t.Fatalf("details = %v", d)
	}
	if !slices.Equal(m.sooner, []shared.ID{r.AssetID}) {
		t.Fatalf("looked up sooner = %v", m.sooner)
	}

	// The same day again changes nothing.
	run(t, s, tenant)
	if len(m.events) != 1 {
		t.Fatalf("%d exposures after a second run", len(m.events))
	}

	// Past the date, the registry still shows it.
	s.now = func() time.Time { return testNow.Add(13 * day) }
	m.regs[0].LookedUpAt = testNow.Add(12 * day)
	run(t, s, tenant)
	open := m.open()
	if len(open) != 1 || open[0].EventType() != exposuredom.EventTypeDomainExpired || open[0].Severity() != exposuredom.SeverityCritical {
		t.Fatalf("open = %+v", open)
	}

	// Renewed.
	m.regs[0] = row("example.com", testNow.Add(375*day), testNow.Add(13*day))
	if res := run(t, s, tenant); res.Resolved != 1 || len(m.open()) != 0 {
		t.Fatalf("result = %+v, open = %v", res, m.open())
	}
}

// A lookup that brought no date leaves the open exposure alone.
func TestCheckTenant_NoDateResolvesNothing(t *testing.T) {
	tenant := shared.NewID()
	s, m := newTest(row("example.com", testNow.Add(10*day), testNow))
	run(t, s, tenant)
	m.regs[0].ExpiresAt, m.regs[0].RegistryExpiresAt = "", ""
	if res := run(t, s, tenant); res.Resolved != 0 || len(m.open()) != 1 {
		t.Fatalf("result = %+v", res)
	}
}

// Accepting this year's exposure does not hide next year's.
func TestCheckTenant_NextYearIsNew(t *testing.T) {
	tenant := shared.NewID()
	s, m := newTest(row("example.com", testNow.Add(10*day), testNow))
	run(t, s, tenant)
	var accepted string
	for fp := range m.events {
		accepted = fp
		m.state[fp] = "accepted"
	}
	run(t, s, tenant)
	if len(m.open()) != 0 {
		t.Fatal("the same date reopened an accepted exposure")
	}
	s.now = func() time.Time { return testNow.Add(365 * day) }
	m.regs[0] = row("example.com", testNow.Add(375*day), testNow.Add(364*day))
	run(t, s, tenant)
	if len(m.open()) != 1 || len(m.events) != 2 || m.state[accepted] != "accepted" {
		t.Fatalf("open = %d, all = %d, first = %s", len(m.open()), len(m.events), m.state[accepted])
	}
}

// One registered domain, several rows: the newest lookup decides, and names
// below the domain say nothing.
func TestCheckTenant_OneDomainOneExposure(t *testing.T) {
	tenant := shared.NewID()
	old := row("example.com", testNow.Add(3*day), testNow.Add(-6*day))
	newest := row("Example.com.", testNow.Add(10*day), testNow)
	s, m := newTest(old, newest, row("www.example.com", testNow.Add(2*day), testNow), row("co.uk", testNow.Add(day), testNow))
	run(t, s, tenant)
	open := m.open()
	if len(open) != 1 || *open[0].AssetID() != newest.AssetID || open[0].Severity() != exposuredom.SeverityMedium {
		t.Fatalf("open = %+v", open)
	}

	// The newest lookup shows the renewal: the stale row does not keep it open.
	m.regs = []Registration{old, row("example.com", testNow.Add(400*day), testNow.Add(time.Hour))}
	run(t, s, tenant)
	if len(m.open()) != 0 {
		t.Fatalf("open = %+v", m.open())
	}
}

func TestCheckTenant_LockedOrNoTenant(t *testing.T) {
	s, m := newTest(row("example.com", testNow.Add(day), testNow))
	m.locked = true
	if run(t, s, shared.NewID()); len(m.events) != 0 {
		t.Fatal("ran beside another instance")
	}
	if _, err := s.CheckTenant(context.Background(), shared.ID{}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("err = %v", err)
	}
}

// The title leads with the domain and says what happened; a date the
// registry shows for a domain it is releasing is never called an expiry date.
func TestEventWording(t *testing.T) {
	at := time.Date(2027, 3, 11, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		v               Verdict
		title, key, not string
	}{
		{Verdict{Outcome: OutcomeExpiring}, "example.com expires on 2027-03-11", "expires_on", "registry_date"},
		{Verdict{Outcome: OutcomeExpiring, Reason: ReasonPassed}, "example.com passed its expiry date on 2027-03-11", "expires_on", "registry_date"},
		{Verdict{Outcome: OutcomeExpired}, "example.com expired", "expires_on", "registry_date"},
		{Verdict{Outcome: OutcomeExpired, Reason: ReasonReleasing}, "example.com is being released", "registry_date", "expires_on"},
		{Verdict{Outcome: OutcomeExpired, Reason: ReasonUnregistered}, "example.com is no longer registered", "expires_on", "registry_date"},
	} {
		c.v.Severity, c.v.EndsAt = exposuredom.SeverityHigh, at
		ev, err := event(shared.NewID(), "example.com", domainVerdict{Verdict: c.v, assetID: shared.NewID()})
		if err != nil {
			t.Fatal(err)
		}
		d := ev.Details()
		if ev.Title() != c.title || d[c.key] != "2027-03-11" || d[c.not] != nil {
			t.Errorf("%s %q: title %q, details %v", c.v.Outcome, c.v.Reason, ev.Title(), d)
		}
	}
}
