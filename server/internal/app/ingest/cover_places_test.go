package ingest

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// coversOneByOne is the rule written plainly, target by target: the
// reference coversLocated is compared with.
func coversOneByOne(targets []coverTarget, name string, properties map[string]any) bool {
	host, path := parseLocator(name)
	locators := [][2]string{{host, path}}
	for _, ip := range ExtractAllIPs(properties, name) {
		locators = append(locators, [2]string{strings.ToLower(ip), ""})
	}
	for _, t := range targets {
		for _, l := range locators {
			if t.coversLocator(l[0], l[1]) {
				return true
			}
		}
	}
	return false
}

func scopeOf(targets ...string) *alterScope {
	s := &alterScope{}
	s.setTargets(targets)
	return s
}

// What a report may change must never become wider, nor narrower: random
// targets and assets that meet often, compared with the rule one by one.
func TestCoversLocated_LikeTheRuleOneByOne(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	pick := func(l []string) string { return l[r.IntN(len(l))] }
	hosts := []string{"example.com", "a.example.com", "b.a.example.com", "badexample.com", "example.com.evil.test", "com", "other.test", ".example.com", "a..example.com", "EXAMPLE.com.",
		"10.0.0.5", "10.0.0.9", "10.0.1.5", "1.10.0.0.5", "::ffff:10.0.0.5", "::ffff:a00:5", "2001:db8::1", "2001:db8:0::1", "fe80::1%eth0", "fe80::1", "010.0.0.5"}
	ranges := []string{"10.0.0.0/24", "10.0.0.7/28", "10.0.0.5/32", "0.0.0.0/0", "::/0", "::ffff:10.0.0.0/120", "2001:db8::/32", "fe80::/10", "10.0.0.0/33"}
	paths := []string{"", "", "/", "/org", "/org/repo", "/org/repo.git", "/org/repo2", "/org/repo/sub", "//org", "/org/", "?q=1", "#x"}
	locator := func() string {
		h := pick(hosts)
		if strings.Contains(h, ":") && r.IntN(2) == 0 {
			h = "[" + h + "]"
		}
		switch n := r.IntN(100); {
		case n < 2:
			return pick([]string{"", " ", "/", "://", "@", ":", "."})
		case n < 20:
			return pick(ranges)
		case n < 25:
			return "git@" + h + ":org/repo.git"
		}
		return pick([]string{"", "", "https://", "HTTP://", "user@"}) + h + pick([]string{"", "", ":443", ":8443"}) + pick(paths)
	}
	addrs := []string{"10.0.0.5", "10.0.0.9", "10.0.1.5", "192.0.2.1", "2001:db8::1", "::ffff:10.0.0.9", "not an address"}
	yes, no := 0, 0
	for range 100_000 {
		targets := make([]string, r.IntN(5))
		for i := range targets {
			targets[i] = locator()
		}
		s := scopeOf(targets...)
		for range 5 {
			name, props := locator(), map[string]any{}
			if r.IntN(3) == 0 {
				props["ip_addresses"] = []any{pick(addrs), pick(addrs)}
			}
			want, got := coversOneByOne(s.targets, name, props), s.coversLocated(name, props)
			switch {
			case got && !want:
				t.Fatalf("WIDER: targets %q now cover %q %v", targets, name, props)
			case want && !got:
				t.Fatalf("narrower: targets %q no longer cover %q %v", targets, name, props)
			case want:
				yes++
			default:
				no++
			}
		}
	}
	if yes < 50_000 || no < 50_000 {
		t.Fatalf("%d covered and %d not: the comparison says little", yes, no)
	}
}

func TestCoversLocated_OutsideTheTargets(t *testing.T) {
	s := scopeOf("example.com", "https://git.test/org/repo", "10.0.0.0/24", "192.0.2.7", "[2001:db8::1]:443")
	for name, want := range map[string]bool{
		"example.com": true, "a.example.com": true, "https://a.example.com:8443/x": true, "192.0.2.7": true, "::ffff:192.0.2.7": true, "10.0.0.200": true, "2001:db8:0::1": true,
		"git.test": true, "git.test/org/repo": true, "git.test/org/repo.git": true, "git.test/org/repo/sub": true,
		"badexample.com": false, "example.com.evil.test": false, "com": false, "example.org": false, "192.0.2.8": false, "10.0.1.1": false, "2001:db8::2": false,
		"git.test/org/repo2": false, "git.test/org": false, "sub.git.test": false, "sub.git.test/org/repo": false, "": false,
	} {
		if got := s.coversLocated(name, nil); got != want {
			t.Errorf("%q: covered %v, want %v", name, got, want)
		}
	}
	if (&alterScope{}).coversLocated("example.com", nil) || scopeOf().coversLocated("example.com", nil) {
		t.Error("a scope without targets covers an asset")
	}
}

// The lookups for an asset do not grow with the targets.
func TestCoversLocated_WorkDoesNotGrowWithTheTargets(t *testing.T) {
	const assets, most = 5_000, 8
	for _, n := range []int{200, 5_000} {
		names, addresses := make([]string, n), make([]string, n)
		for i := range n {
			names[i], addresses[i] = fmt.Sprintf("https://n%d.example.com", i), fmt.Sprintf("10.%d.%d.0/24", i/250, i%250)
		}
		for shape, targets := range map[string][]string{"names": names, "ranges": addresses} {
			s := scopeOf(targets...)
			for i := range assets {
				s.coversLocated(fmt.Sprintf("m%d.example.org", i), map[string]any{"ip_addresses": []any{"192.0.2.1"}})
			}
			if s.places.steps == 0 || s.places.steps > most*assets {
				t.Errorf("%s: %d lookups for %d assets and %d targets, want at most %d", shape, s.places.steps, assets, n, most*assets)
			}
		}
	}
}
