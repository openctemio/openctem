package middleware

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

func TestAdminNetworkGate(t *testing.T) {
	private := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
	}
	gate := AdminNetworkGate(private, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	cases := []struct {
		name, path, remote, xff string
		want                    int
	}{
		{"console from the LAN", "/api/v1/admin/overview", "192.168.1.20:5000", "", http.StatusNoContent},
		{"console sign-in from the LAN", "/api/v1/admin/auth/session", "10.1.2.3:5000", "", http.StatusNoContent},
		{"console from the internet", "/api/v1/admin/overview", "203.0.113.9:5000", "", http.StatusForbidden},
		{"console prefix itself", "/api/v1/admin", "203.0.113.9:5000", "", http.StatusForbidden},
		{"IPv4-mapped IPv6 LAN peer", "/api/v1/admin/overview", "[::ffff:10.0.0.5]:5000", "", http.StatusNoContent},
		{"IPv6 ULA", "/api/v1/admin/overview", "[fd00::5]:5000", "", http.StatusNoContent},
		{"IPv6 internet", "/api/v1/admin/overview", "[2001:db8::1]:5000", "", http.StatusForbidden},
		{"untrusted peer cannot claim a LAN address", "/api/v1/admin/overview", "203.0.113.9:5000", "10.0.0.1", http.StatusForbidden},
		{"trusted proxy forwards an internet client", "/api/v1/admin/overview", "127.0.0.1:5000", "203.0.113.9", http.StatusForbidden},
		{"trusted proxy forwards a LAN client", "/api/v1/admin/overview", "127.0.0.1:5000", "192.168.7.7", http.StatusNoContent},
		{"tenant routes are not gated", "/api/v1/findings", "203.0.113.9:5000", "", http.StatusNoContent},
		{"a look-alike prefix is not the console", "/api/v1/administrators", "203.0.113.9:5000", "", http.StatusNoContent},
		{"unparseable peer refused", "/api/v1/admin/overview", "garbage", "", http.StatusForbidden},
		// Every way of writing the path that the router cleans to the console.
		{"double slash", "/api/v1//admin/overview", "203.0.113.9:5000", "", http.StatusForbidden},
		{"double slash before the prefix", "//api/v1/admin/overview", "203.0.113.9:5000", "", http.StatusForbidden},
		{"dot segment", "/api/v1/./admin/overview", "203.0.113.9:5000", "", http.StatusForbidden},
		{"dot-dot segment", "/api/v1/x/../admin/overview", "203.0.113.9:5000", "", http.StatusForbidden},
		{"trailing slash", "/api/v1/admin/", "203.0.113.9:5000", "", http.StatusForbidden},
		{"encoded letter", "/api/v1/%61dmin/overview", "203.0.113.9:5000", "", http.StatusForbidden},
		{"encoded slash", "/api/v1%2Fadmin/overview", "203.0.113.9:5000", "", http.StatusForbidden},
		{"encoded dot segment", "/api/v1/%2e/admin/overview", "203.0.113.9:5000", "", http.StatusForbidden},
		{"a dot-dot out of the console is not the console", "/api/v1/admin/../findings", "203.0.113.9:5000", "", http.StatusNoContent},
	}
	prev := trustedProxies
	SetTrustedProxies(httpsec.NewTrustedProxySet([]string{"127.0.0.1/32"}))
	t.Cleanup(func() { trustedProxies = prev })
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = tc.remote
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			rec := httptest.NewRecorder()
			gate.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("got %d, want %d (%s)", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestAdminPathReadings(t *testing.T) {
	cases := []struct {
		raw        string
		maybe, all bool
	}{
		{"/api/v1/admin/tenants", true, true},
		{"/api/v1/admin", true, true},
		{"/api/v1/admin/", true, true},
		{"/api/v1//admin/tenants", true, true},
		{"/api/v1/./admin/tenants", true, true},
		{"/api/v1/x/../admin/tenants", true, true},
		{"/api/v1/admin/../findings", false, false},
		{"/api/v1/admin/x/../../findings", false, false},
		{"/api/v1/admin/..%2f..%2ffindings", true, false},
		{"/api/v1%2fadmin/tenants", true, false},
		{"/api/v1/administrators", false, false},
		{"/api/v1/findings", false, false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, tc.raw, nil)
		if got := MayBeAdminAPIRequest(req); got != tc.maybe {
			t.Errorf("MayBeAdminAPIRequest(%q) = %v, want %v", tc.raw, got, tc.maybe)
		}
		if got := OnlyAdminAPIRequest(req); got != tc.all {
			t.Errorf("OnlyAdminAPIRequest(%q) = %v, want %v", tc.raw, got, tc.all)
		}
	}
}

// A console request relayed by a peer inside the deployment's own network
// (ADMIN_DENY_PEER_CIDRS) is refused unless that peer is a trusted proxy,
// even though the peer's own address is in the allow-list.
func TestAdminNetworkGateDeniedPeers(t *testing.T) {
	private := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.0.2.0/24"),
	}
	stack := []netip.Prefix{netip.MustParsePrefix("172.30.80.0/24"), netip.MustParsePrefix("fd00:30::/64")}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	gates := map[string]http.Handler{
		"global": AdminNetworkGate(private, nil, WithDeniedPeers(stack))(ok),
		"route":  RequireAdminNetwork(private, nil, WithDeniedPeers(stack))(ok),
	}
	cases := []struct {
		name, remote, xff string
		want              int
	}{
		{"relay inside the stack network (bridge gateway)", "172.30.80.1:5000", "", http.StatusForbidden},
		{"another service of the stack", "172.30.80.30:5000", "", http.StatusForbidden},
		{"another service of the stack claiming a LAN client", "172.30.80.30:5000", "10.0.0.7", http.StatusForbidden},
		{"IPv4-mapped relay address", "[::ffff:172.30.80.30]:5000", "", http.StatusForbidden},
		{"IPv6 stack peer", "[fd00:30::9]:5000", "", http.StatusForbidden},
		{"trusted proxy in the stack forwards an allowed client", "172.30.80.10:5000", "192.0.2.7", http.StatusNoContent},
		{"trusted proxy in the stack forwards an internet client", "172.30.80.10:5000", "198.51.100.1", http.StatusForbidden},
		{"trusted proxy in the stack, no forwarded address, is its own client", "172.30.80.10:5000", "", http.StatusNoContent},
		{"allowed peer outside the stack network", "172.31.0.5:5000", "", http.StatusNoContent},
		{"LAN peer", "10.1.2.3:5000", "", http.StatusNoContent},
		{"internet peer still refused", "203.0.113.9:5000", "", http.StatusForbidden},
	}
	prev := trustedProxies
	SetTrustedProxies(httpsec.NewTrustedProxySet([]string{"172.30.80.10/32"}))
	t.Cleanup(func() { trustedProxies = prev })
	for gname, gate := range gates {
		for _, tc := range cases {
			t.Run(gname+"/"+tc.name, func(t *testing.T) {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/admin/overview", nil)
				req.RemoteAddr = tc.remote
				if tc.xff != "" {
					req.Header.Set("X-Forwarded-For", tc.xff)
				}
				rec := httptest.NewRecorder()
				gate.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Fatalf("%s from %s (xff %q): got %d, want %d", gname, tc.remote, tc.xff, rec.Code, tc.want)
				}
			})
		}
	}
	// Tenant routes are never affected by the peer deny list.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/findings", nil)
	req.RemoteAddr = "172.30.80.30:5000"
	rec := httptest.NewRecorder()
	gates["global"].ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("tenant route from a stack peer: got %d", rec.Code)
	}
}
