package scanzone

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type recordingResolver struct {
	asked []string
	addrs []netip.Addr
}

func (r *recordingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.asked = append(r.asked, host)
	return r.addrs, nil
}

func TestPlatformResolver_NeverAsksForThePlatformsOwnNames(t *testing.T) {
	inner := &recordingResolver{addrs: []netip.Addr{netip.MustParseAddr("172.30.90.3")}}
	r := PlatformResolver(inner, []string{"localhost", "a1b2c3d4e5f6", "Gateway.Example.COM."})
	refused := []string{
		"postgres", "redis", "api", "x", "POSTGRES.", "", " ",
		"a1b2c3d4e5f6", "gateway.example.com", // hosts file
		"db.local", "host.docker.internal", "redis.default.svc", "redis.default.svc.cluster.local",
		"router.home.arpa", "1.0.0.127.in-addr.arpa", "foo.localhost", "x.invalid",
		"db_1.example.com", "pöstgres.example.com", "-bad.example.com",
		"10.0.0.1", "::1", "0x7f.1", "1.2.3.4.5", "127.1",
	}
	for _, n := range refused {
		if _, err := r.LookupNetIP(context.Background(), "ip", n); !errors.Is(err, ErrNotPlatformResolvable) {
			t.Errorf("%q: err=%v, want ErrNotPlatformResolvable", n, err)
		}
	}
	if len(inner.asked) != 0 {
		t.Fatalf("the resolver was asked %v", inner.asked)
	}
}

func TestPlatformResolver_AsksRootedSoSearchDomainsNeverApply(t *testing.T) {
	inner := &recordingResolver{}
	r := PlatformResolver(inner, nil)
	for _, n := range []string{"db.example.com", "Redis.Prod.", "xn--pstgres-n4a.example.com"} {
		if _, err := r.LookupNetIP(context.Background(), "ip", n); err != nil {
			t.Fatalf("%q: %v", n, err)
		}
	}
	want := []string{"db.example.com.", "redis.prod.", "xn--pstgres-n4a.example.com."}
	for i := range want {
		if inner.asked[i] != want[i] {
			t.Errorf("asked %q, want %q", inner.asked[i], want[i])
		}
	}
}

// A single-label target typed as a URL or host:port never reaches the
// resolver through zone routing either: it is unresolved, like a name that
// does not exist, so routing gives no oracle on the platform's names.
func TestRouter_PlatformNamesAreUnresolvedWithoutALookup(t *testing.T) {
	inner := &recordingResolver{addrs: []netip.Addr{netip.MustParseAddr("172.30.90.3")}}
	z := &Zone{Name: "office", Ranges: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	router := NewRouter([]*Zone{z}, PlatformResolver(inner, nil))
	for _, target := range []string{"https://postgres", "https://redis:6379", "http://api:8080/", "redis:6379", "x"} {
		rt := router.Route(context.Background(), target)
		if !rt.Unresolved || rt.Kind != KindUnresolved || len(rt.Addrs) != 0 || rt.OutsideZones {
			t.Errorf("%q: %+v, want unresolved without addresses", target, rt)
		}
	}
	if len(inner.asked) != 0 {
		t.Fatalf("the resolver was asked %v", inner.asked)
	}
}

// A public name whose record points at a private address (a rebinding-style
// answer) is refused without the address in the reason.
func TestRouter_PrivateAnswerNeverQuoted(t *testing.T) {
	inner := &recordingResolver{addrs: []netip.Addr{netip.MustParseAddr("172.30.90.3"), netip.MustParseAddr("fd00::3")}}
	router := NewRouter([]*Zone{{Name: "office", Ranges: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}}, PlatformResolver(inner, nil))
	rt := router.Route(context.Background(), "https://rebind.example.com:8443/")
	if rt.Kind != KindOutsideZones {
		t.Fatalf("kind %q", rt.Kind)
	}
	for _, a := range []string{"172.30.90.3", "fd00::3"} {
		if contains(rt.Reason, a) {
			t.Errorf("reason quotes %s: %q", a, rt.Reason)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
