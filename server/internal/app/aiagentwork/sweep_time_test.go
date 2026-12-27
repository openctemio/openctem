package aiagentwork

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// slowParts are the repository and the audit log of a busy day: the checks take
// all the time they get, and an entry takes a while.
type slowParts struct {
	aiagentwork.Repository
	entry time.Duration
	left  map[string]time.Duration
}

func (p *slowParts) had(ctx context.Context, what string) {
	p.left[what] = time.Hour
	if until, ok := ctx.Deadline(); ok {
		p.left[what] = time.Until(until)
	}
}

func (p *slowParts) EndOverdue(context.Context) (int, error) { return 0, nil }

func (p *slowParts) OpenClients(context.Context) (map[shared.ID][]mcpoauthdom.Client, error) {
	return nil, nil
}

func (p *slowParts) OpenWork(context.Context) ([]aiagentwork.OpenWork, error) {
	return make([]aiagentwork.OpenWork, 3), nil
}

type slowPeople struct{ Connections }

func (slowPeople) MayHaveWorkTaken(ctx context.Context, _, _ shared.ID) (bool, error) {
	<-ctx.Done()
	return false, ctx.Err()
}

func (p *slowParts) WriteEnded(ctx context.Context, _ func(aiagentwork.Ended) error) error {
	p.had(ctx, "entries")
	<-ctx.Done() // takes all of its time too
	return ctx.Err()
}

func (p *slowParts) TellGivers(ctx context.Context, _ func(aiagentwork.Told) error) error {
	p.had(ctx, "notices")
	return nil
}

func (p *slowParts) Stop(context.Context, shared.ID, shared.ID, shared.ID, bool) (bool, error) {
	return true, nil
}

func (p *slowParts) StopRecorded(ctx context.Context, _, _ shared.ID) error {
	p.had(ctx, "mark")
	return nil
}

func (p *slowParts) LogEvent(context.Context, auditapp.AuditContext, auditapp.AuditEvent) error {
	time.Sleep(p.entry)
	return nil
}

func (p *slowParts) Notify(context.Context, notificationdom.NotificationParams) error { return nil }

func newSlowParts(t *testing.T) (*slowParts, *Service) {
	t.Helper()
	p := &slowParts{left: map[string]time.Duration{}}
	s, err := NewService(p, slowPeople{}, struct{ Scope }{}, p, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p, s
}

// Checks that use up their time leave the entries and the notices theirs.
func TestSweep_EntriesHaveTheirOwnTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, s := newSlowParts(t)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		if _, err := s.Sweep(ctx); err == nil {
			t.Error("a sweep that did not finish says nothing")
		}
		for _, what := range []string{"entries", "notices"} {
			if p.left[what] < 20*time.Second || p.left[what] > 40*time.Second {
				t.Errorf("%s: %v, want about half a minute", what, p.left[what])
			}
		}
	})
}

// An entry that took long does not take the time to mark it.
func TestStop_TheMarkHasItsOwnTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, s := newSlowParts(t)
		p.entry = 29 * time.Second
		if err := s.Stop(t.Context(), shared.NewID(), shared.NewID(), shared.NewID(), false, mcpoauth.Actor{}); err != nil {
			t.Fatal(err)
		}
		if p.left["mark"] != 10*time.Second {
			t.Errorf("%v to mark the entry, want 10s", p.left["mark"])
		}
	})
}

// tenPeople gave work to one agent each. Checking one of them takes a while.
type tenPeople struct {
	slowParts
	people        []aiagentwork.OpenWork
	checked, lost map[shared.ID]bool
	ended         []shared.ID
}

type theirRights struct {
	Connections
	*tenPeople
}

func (r theirRights) MayHaveWorkTaken(ctx context.Context, _, person shared.ID) (bool, error) {
	select {
	case <-time.After(18 * time.Second):
		r.checked[person] = true
		return !r.lost[person], nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// noScope is asked about people who still have their rights: nothing ends.
type noScope struct{ Scope }

func (noScope) StoredCaller(context.Context, shared.ID, shared.ID) (datascope.Caller, error) {
	return datascope.Caller{}, datascope.ErrInactivePrincipal
}

func (p *tenPeople) OpenWork(context.Context) ([]aiagentwork.OpenWork, error) { return p.people, nil }

func (p *tenPeople) EndWork(_ context.Context, _, person, _ shared.ID, works []shared.ID, _ aiagentwork.StopReason) (int, error) {
	p.ended = append(p.ended, person)
	return len(works), nil
}

// With time for three of ten people in a sweep, four sweeps check all of them,
// wherever the first one started.
func TestSweep_GoesOnWhereItStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &tenPeople{slowParts: slowParts{left: map[string]time.Duration{}}, checked: map[shared.ID]bool{}, lost: map[shared.ID]bool{}}
		for i := range 10 {
			p.people = append(p.people, aiagentwork.OpenWork{Tenant: shared.MustIDFromString("00000000-0000-4000-8000-000000000001"),
				Person: shared.MustIDFromString(fmt.Sprintf("00000000-0000-4000-8000-0000000001%02d", i)), Works: []shared.ID{shared.NewID()}})
		}
		last := p.people[9].Person
		p.lost[last] = true
		s, err := NewService(p, theirRights{tenPeople: p}, noScope{}, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for range 4 {
			_, _ = s.Sweep(t.Context())
		}
		if len(p.checked) != 10 {
			t.Errorf("%d of 10 people checked after four sweeps", len(p.checked))
		}
		if !slices.Contains(p.ended, last) {
			t.Error("the last in the list lost a right and keeps open work")
		}
	})
}

// One person whose check never ends does not keep the sweep at their place.
func TestSweep_PassesOverACheckThatHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &tenPeople{slowParts: slowParts{left: map[string]time.Duration{}}, checked: map[shared.ID]bool{}, lost: map[shared.ID]bool{}}
		for i := range 2 {
			p.people = append(p.people, aiagentwork.OpenWork{Person: shared.MustIDFromString(fmt.Sprintf("00000000-0000-4000-8000-0000000001%02d", i)), Works: []shared.ID{shared.NewID()}})
		}
		s, err := NewService(p, hangsFor{theirRights{tenPeople: p}, p.people[0].Person}, noScope{}, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			_, _ = s.Sweep(t.Context())
		}
		if !p.checked[p.people[1].Person] {
			t.Error("the next one was never checked")
		}
	})
}

type hangsFor struct {
	theirRights
	person shared.ID
}

func (h hangsFor) MayHaveWorkTaken(ctx context.Context, tenant, person shared.ID) (bool, error) {
	if person == h.person {
		<-ctx.Done()
		return false, ctx.Err()
	}
	return h.theirRights.MayHaveWorkTaken(ctx, tenant, person)
}
