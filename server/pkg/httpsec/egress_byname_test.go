package httpsec

import (
	"net"
	"slices"
	"testing"
	"time"
)

// byNameOnly allows the names and refuses every address with status.
func byNameOnly(status string) func(string) string {
	return func(target string) string {
		host, _, _ := net.SplitHostPort(target)
		if net.ParseIP(host) != nil {
			return status
		}
		return "200 Connection established"
	}
}

// A proxy that allows by name refuses the checked address; the name is then
// tried once, and remembered.
func TestProxyThatDecidesByName(t *testing.T) {
	proxy := newRuleProxy(t, byNameOnly("403 Forbidden"))
	d := refusalDialer(proxy)
	routes := mainProxy(t, "http://10.1.2.3:3128")
	opts := []ClientOption{UsingRoutes(routes), ForClass(ClassSourceControl), PlatformChosen()}
	now := time.Now()
	prev := statusNow
	statusNow = func() time.Time { return now }
	t.Cleanup(func() { statusNow = prev })

	if err := get(t, d, "http://feed.example.com/", opts...); err != nil {
		t.Fatalf("first request: %v", err)
	}
	if got, want := proxy.take(), []string{"203.0.113.12:80", "feed.example.com:80"}; !slices.Equal(got, want) {
		t.Fatalf("first request asked %v, want %v", got, want)
	}
	if !routes.DecidesByName("main") {
		t.Fatal("the proxy is not remembered as deciding by name")
	}
	if err := get(t, d, "http://feed.example.com/", opts...); err != nil {
		t.Fatalf("second request: %v", err)
	}
	if got, want := proxy.take(), []string{"feed.example.com:80"}; !slices.Equal(got, want) {
		t.Fatalf("second request asked %v, want %v", got, want)
	}

	// New routes start with no memory.
	fresh := mainProxy(t, "http://10.1.2.3:3128")
	if fresh.DecidesByName("main") {
		t.Fatal("new routes kept the memory")
	}

	// And the memory ends on its own.
	now = now.Add(11 * time.Minute)
	if routes.DecidesByName("main") {
		t.Fatal("the memory did not end")
	}
}

// The retry sends a name only where the request could have gone by name at
// all, and only after a 403.
func TestProxyRefusalRetryIsBounded(t *testing.T) {
	sc := ForClass(ClassSourceControl)
	rows := []struct {
		name   string
		url    string
		opts   []ClientOption
		status string
		want   []string
	}{
		{name: "unlisted name", url: "https://git.unlisted.example/", status: "403 Forbidden", want: []string{"203.0.113.11:443"}},
		{name: "known service", url: "https://api.github.com/", status: "403 Forbidden", want: []string{"203.0.113.10:443", "api.github.com:443"}},
		{name: "known service over plain http", url: "http://api.github.com/", status: "403 Forbidden", want: []string{"203.0.113.10:80"}},
		{name: "address literal", url: "https://203.0.113.10/", status: "403 Forbidden", want: []string{"203.0.113.10:443"}},
		{name: "sign-in wanted", url: "https://api.github.com/", status: "407 Proxy Authentication Required", want: []string{"203.0.113.10:443"}},
		{name: "proxy error", url: "https://api.github.com/", status: "502 Bad Gateway", want: []string{"203.0.113.10:443"}},
		{name: "blocked answer", url: "https://blocked.example.com/", status: "403 Forbidden", want: nil},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			proxy := newRuleProxy(t, func(string) string { return row.status })
			routes := mainProxy(t, "http://10.1.2.3:3128")
			err := get(t, refusalDialer(proxy), row.url, append([]ClientOption{UsingRoutes(routes), sc}, row.opts...)...)
			if err == nil {
				t.Fatal("no error")
			}
			if got := proxy.take(); !slices.Equal(got, row.want) {
				t.Fatalf("proxy was asked %v, want %v", got, row.want)
			}
			if routes.DecidesByName("main") {
				t.Fatal("a refusal was remembered")
			}
		})
	}
}
