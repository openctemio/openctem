package aitriage

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ask is n requests of one person at one moment.
type ask struct {
	at     time.Duration
	lane   Lane
	tenant shared.ID
	person shared.ID
	n      int
}

type answered struct {
	ask
	waited, done time.Duration
}

// serve runs the queue by a clock: `places` answers at once, each takes
// `takes`; perMinute > 0 bounds the calls of a minute.
func serve(asks []ask, places int, takes time.Duration, perMinute int) []answered {
	type run struct{ ask }
	start := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	pending := []run{}
	for _, a := range asks {
		for range a.n {
			pending = append(pending, run{a})
		}
	}
	slices.SortStableFunc(pending, func(a, b run) int { return int(a.at - b.at) })
	free, turns, out := make([]time.Duration, places), NewTurns(0), []answered{}
	var waiting []run
	var calls []time.Duration
	for len(pending)+len(waiting) > 0 {
		p := 0
		for i := range free {
			if free[i] < free[p] {
				p = i
			}
		}
		now := free[p]
		if len(waiting) == 0 {
			now = max(now, pending[0].at)
		}
		if perMinute > 0 && len(calls) >= perMinute {
			now = max(now, calls[len(calls)-perMinute]+time.Minute)
		}
		for len(pending) > 0 && pending[0].at <= now {
			waiting, pending = append(waiting, pending[0]), pending[1:]
		}
		var groups []Waiting
		first := map[int]int{} // group: index in waiting
		for i, r := range waiting {
			g := slices.IndexFunc(groups, func(w Waiting) bool {
				return w.Lane == r.lane && w.Tenant == r.tenant && w.Person == r.person
			})
			if g < 0 {
				g = len(groups)
				first[g] = i
				groups = append(groups, Waiting{Lane: r.lane, Tenant: r.tenant, Person: r.person, Oldest: start.Add(r.at)})
			}
			groups[g].Count++
		}
		i := first[turns.Next(groups)]
		r := waiting[i]
		waiting = slices.Delete(waiting, i, i+1)
		calls = append(calls, now)
		free[p] = now + takes
		out = append(out, answered{r.ask, now + takes - r.at, now + takes})
	}
	return out
}

func people(tenant shared.ID, n int, over, from time.Duration) (out []ask) {
	for i := range n {
		out = append(out, ask{from + over*time.Duration(i)/time.Duration(n), LanePress, tenant, shared.NewID(), 1})
	}
	return out
}

func longest(in []answered, lane Lane) (n int, most time.Duration) {
	for _, a := range in {
		if a.lane == lane {
			n++
			most = max(most, a.waited)
		}
	}
	return n, most
}

// The five cases of the study, by a clock.
func TestQueue_TheFiveCases(t *testing.T) {
	org := shared.NewID()
	small, cloud := 20*time.Second, 12*time.Second
	auto := ask{0, LaneAutomatic, org, shared.ID{}, 300}
	for name, tc := range map[string]struct {
		asks      []ask
		places    int
		takes     time.Duration
		perMinute int
		people    int
		longest   time.Duration
	}{
		"30 people, a cloud model":             {people(org, 30, 2*time.Minute, 0), 20, cloud, 20, 30, 45 * time.Second},
		"30 people, a model of their own":      {people(org, 30, 2*time.Minute, 0), 2, small, 0, 30, 3*time.Minute + 20*time.Second},
		"300 automatic, 5 people press":        {append(people(org, 5, 5*time.Minute, time.Minute), auto), 2, small, 0, 5, 80 * time.Second},
		"one chose 100, 10 press one":          {append(people(org, 10, 2*time.Minute, 30*time.Second), ask{0, LaneChosen, org, shared.NewID(), 100}), 20, cloud, 20, 10, 90 * time.Second},
		"100 people, a stronger model at home": {people(org, 100, 5*time.Minute, 0), 4, small, 0, 100, 4 * time.Minute},
	} {
		got := serve(tc.asks, tc.places, tc.takes, tc.perMinute)
		n, most := longest(got, LanePress)
		total := 0
		for _, a := range tc.asks {
			total += a.n
		}
		t.Logf("%s: longest wait %s", name, most)
		if len(got) != total || n != tc.people || most > tc.longest {
			t.Errorf("%s: %d of %d answered, %d people, longest wait %s, want at most %s", name, len(got), total, n, most, tc.longest)
		}
	}
}

// Nobody waits for more than a few automatic runs, and automatic runs go on
// while people press without end.
func TestQueue_LowerLanesAreNotForgotten(t *testing.T) {
	org := shared.NewID()
	w := []Waiting{
		{Lane: LanePress, Tenant: org, Person: shared.NewID(), Count: 1000, Oldest: time.Unix(100, 0)},
		{Lane: LaneChosen, Tenant: org, Person: shared.NewID(), Count: 1000, Oldest: time.Unix(90, 0)},
		{Lane: LaneAutomatic, Tenant: org, Count: 1000, Oldest: time.Unix(10, 0)},
	}
	turns, got := NewTurns(0), map[Lane]int{}
	for range 100 {
		got[w[turns.Next(w)].Lane]++
	}
	if got[LanePress] != 80 || got[LaneAutomatic] != 20 {
		t.Errorf("of 100 runs: %v", got)
	}
}

func TestQueue_OrganizationsThenPeopleTakeTurns(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	p1, p2, p3 := shared.NewID(), shared.NewID(), shared.NewID()
	w := []Waiting{
		{LanePress, a, p1, 100, time.Unix(1, 0)}, {LanePress, a, p2, 2, time.Unix(2, 0)}, {LanePress, b, p3, 2, time.Unix(3, 0)},
	}
	turns, got := NewTurns(0), []shared.ID{}
	for range 6 {
		got = append(got, w[turns.Next(w)].Person)
	}
	if want := []shared.ID{p1, p3, p2, p3, p1, p2}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
	if (&Turns{}).Started != 0 || NewTurns(7).Next(nil) != -1 {
		t.Error("an empty queue has a next run")
	}
}

// The place shown is the place it gets.
func TestQueue_AheadIsTheRealPlace(t *testing.T) {
	a, b, x, y, z := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	groups := func() []Waiting {
		return []Waiting{
			{LanePress, a, x, 3, time.Unix(1, 0)}, {LaneChosen, b, y, 5, time.Unix(2, 0)},
			{LaneAutomatic, a, shared.ID{}, 7, time.Unix(0, 0)}, {LanePress, b, z, 2, time.Unix(4, 0)},
		}
	}
	for g, w := range groups() {
		for earlier := range w.Count {
			ahead := NewTurns(3).Ahead(groups(), g, earlier, 100)
			turns, all, seen := NewTurns(3), groups(), 0
			for n := 0; ; n++ {
				if turns.Next(all) == g {
					if seen == earlier {
						if ahead != n {
							t.Errorf("group %d, %d earlier: shown %d, started after %d", g, earlier, ahead, n)
						}
						break
					}
					seen++
				}
			}
		}
	}
}

// On a connection organizations share, the time is told in steps, so that it
// does not count what others have waiting.
func TestQueue_AboutShown(t *testing.T) {
	for d, want := range map[time.Duration]time.Duration{
		20 * time.Second: time.Minute, time.Minute: time.Minute, 61 * time.Second: 2 * time.Minute,
		5*time.Minute + time.Second: 10 * time.Minute, 31 * time.Minute: time.Hour, 9 * time.Hour: time.Hour, 0: 0,
	} {
		if got := AboutShown(d, true); got != want {
			t.Errorf("shown %s for %s, want %s", got, d, want)
		}
	}
	if AboutShown(37*time.Second, false) != 37*time.Second {
		t.Error("an own connection needs no steps")
	}
}

// An AI check of many findings never goes before a person's request, and goes
// on while automatic triage has work without end.
func TestQueue_AChecksLaneIsTheLast(t *testing.T) {
	org, other := shared.NewID(), shared.NewID()
	check := Waiting{Lane: LaneCheck, Tenant: org, Person: shared.NewID(), Count: 1000, Oldest: time.Unix(1, 0)}
	press := Waiting{Lane: LanePress, Tenant: org, Person: shared.NewID(), Count: 1000, Oldest: time.Unix(100, 0)}
	chosen := Waiting{Lane: LaneChosen, Tenant: other, Person: shared.NewID(), Count: 1000, Oldest: time.Unix(90, 0)}
	auto := Waiting{Lane: LaneAutomatic, Tenant: other, Count: 1000, Oldest: time.Unix(0, 0)}
	for name, tc := range map[string]struct {
		w    []Waiting
		want map[Lane]int
	}{
		"beside a press":                {[]Waiting{check, press}, map[Lane]int{LanePress: 100}},
		"beside chosen findings":        {[]Waiting{check, chosen}, map[Lane]int{LaneChosen: 100}},
		"beside a press and automatic":  {[]Waiting{check, press, auto}, map[Lane]int{LanePress: 80, LaneAutomatic: 20}},
		"beside automatic triage alone": {[]Waiting{check, auto}, map[Lane]int{LaneAutomatic: 80, LaneCheck: 20}},
		"alone":                         {[]Waiting{check}, map[Lane]int{LaneCheck: 100}},
	} {
		turns, got := NewTurns(0), map[Lane]int{}
		for range 100 {
			got[tc.w[turns.Next(tc.w)].Lane]++
		}
		if !maps.Equal(got, tc.want) {
			t.Errorf("%s: of 100 runs %v, want %v", name, got, tc.want)
		}
	}
}
