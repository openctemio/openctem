package ingestreport

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestRunPlaces_Covered(t *testing.T) {
	l := func(v ...string) []string { return v }
	url := FindingPlace{Location: "https://app.example.com/admin", Asset: "app.example.com", Port: 443}
	alt := FindingPlace{Location: "https://app.example.com:8443/admin", Asset: "app.example.com", Port: 8443}
	host := FindingPlace{Asset: "10.0.0.5", Port: 22}
	cases := []struct {
		name                       string
		place                      FindingPlace
		earlier, covered, excluded []string
		want                       bool
	}{
		{"the same origin", url, l("https://app.example.com"), l("https://app.example.com"), nil, true},
		{"the default port written out", url, l("https://app.example.com"), l("https://APP.example.com:443/"), nil, true},
		{"another port of the host", url, l("https://app.example.com", "https://app.example.com:8443"), l("https://app.example.com:8443"), nil, false},
		{"the port of the finding only", alt, l("https://app.example.com", "https://app.example.com:8443"), l("https://app.example.com:8443"), nil, true},
		{"another scheme", url, l("https://app.example.com"), l("http://app.example.com"), nil, false},
		{"another path", url, l("https://app.example.com/a"), l("https://app.example.com/b"), nil, false},
		{"a bare host, then its origin", url, l("app.example.com"), l("https://app.example.com"), nil, true},
		{"a bare host, then another origin of it", url, l("app.example.com"), l("https://app.example.com:8443"), nil, false},
		{"an origin, then the bare host", url, l("https://app.example.com"), l("app.example.com"), nil, false},
		{"found through host and origin, only the host again", alt, l("app.example.com", "https://app.example.com:8443"), l("app.example.com"), nil, false},
		{"a name under a domain target", url, l("example.com"), l("example.com"), nil, true},
		{"a look-alike host is another host", url, l("app.example.com"), l("badapp.example.com"), nil, false},
		{"found through a redirect: every earlier target", url, l("a.test", "b.test"), l("a.test"), nil, false},
		{"found through a redirect: all of them again", url, l("a.test", "b.test"), l("b.test", "a.test"), nil, true},
		{"the same range", host, l("10.0.0.0/24"), l("10.0.0.0/24"), nil, true},
		{"a smaller range with the address", host, l("10.0.0.0/24"), l("10.0.0.0/28"), nil, true},
		{"a smaller range without it", host, l("10.0.0.0/24"), l("10.0.0.128/25"), nil, false},
		{"the address of the range", host, l("10.0.0.0/24"), l("10.0.0.5"), nil, true},
		{"the address was excluded", host, l("10.0.0.0/24"), l("10.0.0.0/24"), l("10.0.0.4-10.0.0.9"), false},
		{"another address was excluded", host, l("10.0.0.0/24"), l("10.0.0.0/24"), l("10.0.0.9"), true},
		{"an unreadable exclusion", host, l("10.0.0.0/24"), l("10.0.0.0/24"), l("10.0.0.x-y"), false},
		{"the name was excluded", url, l("https://app.example.com"), l("https://app.example.com"), l("app.example.com"), false},
		{"a parent name was excluded", url, l("https://app.example.com"), l("https://app.example.com"), l("Example.com."), false},
		{"a name under it was excluded", url, l("https://app.example.com"), l("https://app.example.com"), l("x.app.example.com"), true},
		{"a look-alike name was excluded", url, l("https://app.example.com"), l("https://app.example.com"), l("ample.com"), true},
		{"a name found through a range with an excluded address", url, l("10.0.0.0/24"), l("10.0.0.0/24"), l("10.0.0.9/32"), false},
		{"a name found through a range", url, l("10.0.0.0/24"), l("10.0.0.0/24"), nil, true},
		{"a name of a job that also has a range", url, l("https://app.example.com", "10.0.0.0/24"), l("https://app.example.com", "10.0.0.0/24"), l("10.0.0.9/32"), true},
		{"no earlier targets", url, nil, l("https://app.example.com"), nil, false},
		{"no covered targets", url, l("https://app.example.com"), nil, nil, false},
		{"no place", FindingPlace{}, l("https://app.example.com"), l("https://app.example.com"), nil, false},
		{"IPv6", FindingPlace{Location: "http://[2001:db8::1]:8080/x"}, l("http://[2001:db8::1]:8080"), l("http://[2001:DB8::1]:8080"), nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := NewRunPlaces(map[string][]string{"s": c.earlier}, c.covered, c.excluded).Covered(c.place, "s"); got != c.want {
				t.Fatalf("Covered = %v, want %v", got, c.want)
			}
			if got := placeCoveredOneByOne(c.place, c.earlier, c.covered, c.excluded); got != c.want {
				t.Fatalf("one by one = %v, want %v", got, c.want)
			}
		})
	}
}

// Random jobs over few hosts, ports, paths and ranges, so that they meet
// often: RunPlaces answers like the rule written plainly.
func TestRunPlaces_LikeTheRuleOneByOne(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	hosts := []string{"example.com", "a.example.com", "b.a.example.com", "xa.example.com", "other.test", "10.0.0.5", "10.0.0.9", "10.0.1.5", "2001:db8::1", "::ffff:10.0.0.5", "fe80::1%eth0", "1.10.0.0.5", "EXAMPLE.com."}
	ranges := []string{"10.0.0.0/24", "10.0.0.0/28", "10.0.0.5/32", "10.0.0.7/24", "2001:db8::/32", "::ffff:10.0.0.0/120", "fe80::/10", "0.0.0.0/0"}
	junk := []string{"", " ", "http://", "://x", "a b", "10.0.0.0/99", "%zz"}
	pick := func(l []string) string { return l[r.IntN(len(l))] }
	target := func() string {
		h := pick(hosts)
		if strings.Contains(h, ":") && r.IntN(3) > 0 {
			h = "[" + h + "]"
		}
		switch n := r.IntN(100); {
		case n < 2:
			return pick(junk)
		case n < 25:
			return pick(ranges)
		case n < 50:
			return h
		default:
			return pick([]string{"", "http://", "https://", "tcp://"}) + h + pick([]string{"", ":80", ":443", ":8443"}) + pick([]string{"", "", "/", "/a", "/a?b=1"})
		}
	}
	list := func(most int) []string {
		out := make([]string, r.IntN(most+1))
		for i := range out {
			out[i] = target()
		}
		return out
	}
	exclusions := []string{"10.0.0.9", "10.0.0.4-10.0.0.6", "10.0.0.0/28", "::ffff:10.0.0.5", "a.example.com", "Example.com.", "ample.com", "10.0.0.x-y", "", "other.test:80", "2001:db8::1"}
	yes := 0
	for range 60_000 {
		earlier := map[string][]string{"one": list(4), "two": list(4)}
		covered := list(6)
		for _, e := range earlier["one"] { // often the same job again
			if r.IntN(3) > 0 {
				covered = append(covered, e)
			}
		}
		var excluded []string
		for range r.IntN(3) * r.IntN(2) {
			excluded = append(excluded, pick(exclusions))
		}
		run := NewRunPlaces(earlier, covered, excluded)
		for range 6 {
			p := FindingPlace{Asset: target(), Port: []int{0, 80, 443, 8443}[r.IntN(4)]}
			if r.IntN(2) == 0 {
				p.Location = target()
			}
			scan := pick([]string{"one", "one", "two", "gone"})
			want := placeCoveredOneByOne(p, earlier[scan], covered, excluded)
			if got := run.Covered(p, scan); got != want {
				t.Fatalf("Covered(%+v, %s) = %v, want %v\nearlier %q\ncovered %q\nexcluded %q", p, scan, got, want, earlier[scan], covered, excluded)
			}
			if want {
				yes++
			}
		}
	}
	if yes < 10_000 {
		t.Fatalf("only %d places covered: the comparison says little", yes)
	}
}

// The work grows with the findings plus the targets. Judging each finding
// against each target took minutes for a few thousand names.
func TestRunPlaces_WorkGrowsWithTheSum(t *testing.T) {
	const findings = 10_000
	for _, targets := range []int{200, 5_000} {
		for shape, name := range map[string]func(int) string{
			"names":            func(i int) string { return fmt.Sprintf("https://n%05d.example.com", i) },
			"addresses":        func(i int) string { return fmt.Sprintf("10.0.%d.%d", i/250, i%250) },
			"single ranges":    func(i int) string { return fmt.Sprintf("10.0.%d.%d/32", i/250, i%250) },
			"paths of a host":  func(i int) string { return fmt.Sprintf("https://app.example.com/%d", i) },
			"names elsewhere":  func(i int) string { return fmt.Sprintf("https://n%05d.example.org", i) },
			"names excluded":   func(i int) string { return fmt.Sprintf("x%05d.example.net", i) },
			"ports of a host":  func(i int) string { return fmt.Sprintf("app.example.com:%d", i+1) },
			"parents of names": func(i int) string { return fmt.Sprintf("n%05d.example.com", i) },
		} {
			list := make([]string, targets)
			for i := range list {
				list[i] = name(i)
			}
			run, most := NewRunPlaces(map[string][]string{"s": list}, list, nil), 3*(findings+targets)
			for i := range findings {
				if run.steps > most {
					t.Fatalf("%s: %d steps for the first %d findings and %d targets, want at most %d for %d findings", shape, run.steps, i, targets, most, findings)
				}
				host := fmt.Sprintf("n%05d.example.com", i%targets)
				switch shape {
				case "addresses", "single ranges":
					host = fmt.Sprintf("10.0.%d.%d", i%targets/250, i%targets%250)
				case "paths of a host":
					host = "app.example.com"
				}
				if !run.Covered(FindingPlace{Location: "https://" + host + "/a"}, "s") {
					t.Fatalf("%s: %s is not covered", shape, host)
				}
			}
		}
	}
}

// placeCoveredOneByOne is the rule written plainly, target by target: the
// reference RunPlaces is compared with. It reports whether a run looked again at the place of a finding:
// every target of the earlier job that could have found it is covered again.
//
// A target could have found it when it names the finding's host (or a range
// or parent domain of it) and not another port. When no earlier target names
// the host (a redirect, an address behind a name) any of them could have, so
// all of them count. A target is covered again by the same target, and a
// host or range also by the finding's own origin or address. An excluded
// address was not looked at. Without targets on either side nothing is known.
func placeCoveredOneByOne(p FindingPlace, earlier, covered, excluded []string) bool {
	own := placeOf(p)
	if own.host == "" || len(earlier) == 0 || len(covered) == 0 || excludesHostOneByOne(excluded, own.host) {
		return false
	}
	now := make([]jobTarget, 0, len(covered))
	for _, t := range covered {
		if jt, ok := parseJobTarget(t); ok {
			now = append(now, jt)
		}
	}
	var could, all []jobTarget
	for _, t := range earlier {
		jt, ok := parseJobTarget(t)
		if !ok {
			return false
		}
		all = append(all, jt)
		if jt.names(own) {
			could = append(could, jt)
		}
	}
	if len(could) == 0 {
		could = all
	}
	_, err := netip.ParseAddr(own.host)
	for _, t := range could {
		// A name found through a range: its address may be a left out one.
		if err != nil && t.prefix.IsValid() && len(excluded) > 0 {
			return false
		}
		if !t.coveredBy(now, own) {
			return false
		}
	}
	return true
}

// names reports whether the target could have led to the place.
func (t jobTarget) names(p jobTarget) bool {
	if t.prefix.IsValid() {
		a, err := netip.ParseAddr(p.host)
		return err == nil && t.prefix.Contains(a)
	}
	if t.host != p.host && !strings.HasSuffix(p.host, "."+t.host) {
		return false
	}
	return t.port == "" || p.port == "" || t.port == p.port
}

func (t jobTarget) coveredBy(now []jobTarget, p jobTarget) bool {
	bare := t.prefix.IsValid() || (t.scheme == "" && t.port == "" && t.path == "")
	for _, n := range now {
		if n == t {
			return true
		}
		if !bare {
			continue
		}
		if n.prefix.IsValid() || n.host != p.host || n.path != "" {
			// A range covers the same address of another range.
			if t.prefix.IsValid() && n.prefix.IsValid() && n.names(p) {
				return true
			}
			continue
		}
		// The address of a range on its own, or the finding's own origin.
		if (n.port == "" && n.scheme == "" && t.prefix.IsValid()) ||
			(n.scheme != "" && n.scheme == p.scheme && n.port == p.port) {
			return true
		}
	}
	return false
}

// excludesHostOneByOne reports whether an exclusion (an address, a range,
// "first-last", or a name with everything under it) holds host. The platform
// sends addresses and ranges only (scan.JobExclusions) and the sensor refuses
// anything else; a name is read for the day that changes. One it cannot read
// excludes everything.
func excludesHostOneByOne(excluded []string, host string) bool {
	a, err := netip.ParseAddr(host)
	for _, e := range excluded {
		e = strings.TrimSpace(e)
		if pfx, perr := netip.ParsePrefix(e); perr == nil {
			if err == nil && pfx.Contains(a) {
				return true
			}
			continue
		}
		first, last, _ := strings.Cut(e, "-")
		if last == "" {
			last = first
		}
		lo, lerr := netip.ParseAddr(strings.TrimSpace(first))
		hi, herr := netip.ParseAddr(strings.TrimSpace(last))
		if lerr != nil || herr != nil {
			if h, _, serr := net.SplitHostPort(e); serr == nil {
				e = h
			}
			e = strings.TrimSuffix(strings.ToLower(e), ".")
			if e == "" || e == host || strings.HasSuffix(host, "."+e) || strings.ContainsAny(e, "-*/") {
				return true
			}
			continue
		}
		if err == nil && lo.Unmap().Compare(a) <= 0 && a.Compare(hi.Unmap()) <= 0 {
			return true
		}
	}
	return false
}
