package runlog

import (
	"net/netip"
	"testing"
)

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
		if got := TargetsHold(JobTargets{Targets: c.targets, Logged: c.logged}, c.q, c.known); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
