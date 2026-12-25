package runlog

import (
	"math/rand/v2"
	"net/netip"
	"testing"
)

// targetsHold judges one job for one question.
func targetsHold(j JobTargets, q Query, known []string) Held {
	if held := NewMatcher([]Subject{{Host: q.Host, Addr: q.Addr, Known: known}}).Match(j); held != nil {
		return held[0]
	}
	return HeldNo
}

func TestTargetsHold(t *testing.T) {
	addr := func(s string) Query { return Query{Addr: netip.MustParseAddr(s)} }
	host := func(s string) Query { return Query{Host: s} }
	for _, c := range []struct {
		name    string
		targets []string
		logged  []string
		q       Query
		known   []string
		want    Held
	}{
		{name: "no readable list", q: host("a.example.com"), want: HeldUnknown},
		{name: "the name", targets: []string{"b.example.com", "A.example.com."}, q: host("a.example.com"), want: HeldYes},
		{name: "a URL of the name", targets: []string{"https://a.example.com:8443/x"}, q: host("a.example.com"), want: HeldYes},
		{name: "another name", targets: []string{"b.example.com"}, q: host("a.example.com"), want: HeldNo},
		{name: "the parent domain", targets: []string{"example.com"}, q: host("a.example.com"), want: HeldUnknown},
		{name: "a URL of the parent domain", targets: []string{"https://example.com/"}, q: host("a.b.example.com"), want: HeldUnknown},
		{name: "a look-alike domain", targets: []string{"ample.com"}, q: host("a.example.com"), want: HeldNo},
		{name: "a name under the host", targets: []string{"x.a.example.com"}, q: host("a.example.com"), want: HeldNo},
		{name: "a wildcard", targets: []string{"*.example.com"}, q: host("a.example.com"), want: HeldYes},
		{name: "a wildcard of another domain", targets: []string{"*.ample.com"}, q: host("a.example.com"), want: HeldNo},
		{name: "a wildcard in another form", targets: []string{"*.example.com."}, q: host("a.example.com"), want: HeldYes},
		{name: "a wildcard that cannot be read", targets: []string{"*.bad host"}, q: host("a.example.com"), want: HeldUnknown},
		{name: "the address", targets: []string{"192.0.2.9"}, q: addr("192.0.2.9"), want: HeldYes},
		{name: "the address with a port", targets: []string{"192.0.2.9:22"}, q: addr("192.0.2.9"), want: HeldYes},
		{name: "a range", targets: []string{"192.0.2.0/24"}, q: addr("192.0.2.9"), want: HeldYes},
		{name: "another range", targets: []string{"198.51.100.0/24"}, q: addr("192.0.2.9"), want: HeldNo},
		{name: "first to last", targets: []string{"192.0.2.1-192.0.2.9"}, q: addr("192.0.2.9"), want: HeldYes},
		{name: "first to last, short", targets: []string{"192.0.2.1-9"}, q: addr("192.0.2.10"), want: HeldNo},
		{name: "IPv6 range", targets: []string{"2001:db8::/64"}, q: addr("2001:db8::7"), want: HeldYes},
		{name: "a name known to be at the address", targets: []string{"a.example.com"}, q: addr("192.0.2.9"), known: []string{"a.example.com"}, want: HeldYes},
		{name: "a name that was elsewhere", targets: []string{"a.example.com"}, logged: []string{"a.example.com"}, q: addr("192.0.2.9"), want: HeldNo},
		{name: "a name that did not respond", targets: []string{"a.example.com"}, q: addr("192.0.2.9"), want: HeldUnknown},
		{name: "a range that holds the name's address", targets: []string{"192.0.2.0/24"}, q: host("a.example.com"), known: []string{"192.0.2.9"}, want: HeldYes},
		{name: "a range, the name is elsewhere", targets: []string{"192.0.2.0/24"}, q: host("a.example.com"), known: []string{"198.51.100.1"}, want: HeldNo},
		{name: "a range, the name has no known address", targets: []string{"192.0.2.0/24"}, q: host("a.example.com"), want: HeldUnknown},
		{name: "yes wins over unknown", targets: []string{"c.example.com", "192.0.2.9"}, q: addr("192.0.2.9"), want: HeldYes},
	} {
		if got := targetsHold(JobTargets{Targets: c.targets, Logged: c.logged}, c.q, c.known); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// Many subjects judged at once are judged as each alone.
func TestMatcher_ManySubjects(t *testing.T) {
	r := rand.New(rand.NewPCG(679, 1))
	one := func(of ...string) string { return of[r.IntN(len(of))] }
	names := []string{"example.com", "a.example.com", "b.a.example.com", "example.org", "ample.com"}
	addrs := []string{"192.0.2.1", "192.0.2.9", "192.0.2.255", "198.51.100.1", "2001:db8::1", "0.0.0.0", "255.255.255.255"}
	targets := append(append([]string{"*.example.com", "*.a.example.com", "192.0.2.0/24", "192.0.2.8/30", "0.0.0.0/0", "::/0", "2001:db8::/127",
		"192.0.2.1-9", "192.0.2.9-192.0.2.1", "192.0.2.1-2001:db8::1", "https://a.example.com:8443/x", "192.0.2.9:22", "[2001:db8::1]:443", "bad host", ""}, names...), addrs...)
	held := map[Held]int{}
	for range 3000 {
		subjects := make([]Subject, 1+r.IntN(8))
		for i := range subjects {
			if r.IntN(2) == 0 {
				subjects[i].Host = one(names...)
				for range r.IntN(3) {
					subjects[i].Known = append(subjects[i].Known, one(addrs...))
				}
				continue
			}
			subjects[i].Addr = netip.MustParseAddr(one(addrs...))
			for range r.IntN(3) {
				subjects[i].Known = append(subjects[i].Known, one(names...))
			}
		}
		var j JobTargets
		for range r.IntN(4) {
			j.Targets = append(j.Targets, one(targets...))
		}
		for range r.IntN(3) {
			j.Logged = append(j.Logged, one(names...))
		}
		all := NewMatcher(subjects).Match(j)
		for i, s := range subjects {
			got := HeldNo
			if all != nil {
				got = all[i]
			}
			if want := targetsHold(j, Query{Host: s.Host, Addr: s.Addr}, s.Known); got != want {
				t.Fatalf("%+v in %+v: %d together, %d alone", s, j, got, want)
			}
			held[got]++
		}
	}
	if len(held) != 3 || held[HeldNo] < 500 {
		t.Errorf("answers %v", held)
	}
}
