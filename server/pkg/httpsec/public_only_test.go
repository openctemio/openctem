package httpsec

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// SECURITY: no setting of the installation opens a private address for a
// public-only client: not the server's ranges, not the console's, not the
// development switch, not the per-request mark.
func TestPublicOnlyDialer_IgnoresOpenedRanges(t *testing.T) {
	ten := mustCIDR(t, "10.0.0.0/8")
	for name, p := range map[string]*egressPolicy{
		"server range":       {env: []*net.IPNet{ten}},
		"console range":      {console: []*net.IPNet{ten}},
		"development switch": {all: true},
	} {
		t.Run(name, func(t *testing.T) {
			setPolicyForTest(t, p)
			res := &tableResolver{answers: map[string][]string{
				"inside.example.com": {"10.1.2.3"},
				"mixed.example.com":  {"203.0.113.10", "10.1.2.3"},
			}}
			d := publicOnlyDialer(guardedDialer{resolver: res, dial: refuseDial(t)})
			ctx := WithInstancePrivate(context.Background())
			for _, host := range []string{"10.1.2.3", "fd12:3456::1", "127.0.0.1", "169.254.169.254", "localhost",
				"::ffff:10.1.2.3", "inside.example.com", "mixed.example.com"} {
				if _, err := d.dialContext(ctx, "tcp", net.JoinHostPort(host, "443")); !errors.Is(err, ErrBlockedDestination) {
					t.Errorf("%s: want ErrBlockedDestination, got %v", host, err)
				}
			}
			rec := &recordingDial{}
			d.dial = rec.dial
			_, _ = d.dialContext(ctx, "tcp", "203.0.113.10:443")
			if len(rec.addrs) != 1 {
				t.Errorf("a public address must be dialed, dialed %v", rec.addrs)
			}
		})
	}
}

// The name is asked once and the checked address is dialed: a second answer
// cannot move the connection.
func TestPublicOnlyDialer_PinsTheCheckedAddress(t *testing.T) {
	dns := newRebindDNS(t, map[string][]net.IP{"idp.example.com": {net.ParseIP("203.0.113.10"), net.ParseIP("10.1.2.3")}})
	rec := &recordingDial{}
	d := publicOnlyDialer(guardedDialer{resolver: resolverFor(dns), dial: rec.dial})
	_, _ = d.dialContext(context.Background(), "tcp", "idp.example.com:443")
	if len(rec.addrs) != 1 || rec.addrs[0] != "203.0.113.10:443" {
		t.Fatalf("dialed %v, want the checked address", rec.addrs)
	}
	if n := dns.aQueries("idp.example.com"); n != 1 {
		t.Fatalf("asked %d times, want once", n)
	}
}

func TestCheckPublicURL(t *testing.T) {
	setPolicyForTest(t, &egressPolicy{all: true})
	for raw, ok := range map[string]bool{
		"https://idp.example.com":            true,
		"https://idp.example.com:8443/realm": true,
		"https://203.0.113.10/":              true,
		"http://idp.example.com":             false,
		"ftp://idp.example.com":              false,
		"https://user:pw@idp.example.com":    false,
		"https://user@idp.example.com":       false,
		"https://":                           false,
		"idp.example.com":                    false,
		"https://localhost/":                 false,
		"https://LOCALHOST./":                false,
		"https://metadata.google.internal/":  false,
		"https://10.1.2.3/":                  false,
		"https://[::1]/":                     false,
		"https://[fd12:3456::1]/":            false,
		"https://[::ffff:169.254.169.254]/":  false,
		"https://idp.example.com/%zz":        false,

		// Other spellings of an address, which a browser reads as one.
		"https://127.1/":                false,
		"https://127.1./":               false,
		"https://2130706433/":           false,
		"https://0x7f000001/":           false,
		"https://0X7F.0.0.1/":           false,
		"https://127.0.0.0x1/":          false,
		"https://0177.0.0.1/":           false,
		"https://10.1.2.3./":            false,
		"https://\uff11\uff12\uff17.1/": false,
		"https://[fe80::1%25eth0]/":     false,
		"https://[2001:db8::1%25eth0]/": false,

		// Digits elsewhere in a name are ordinary.
		"https://login.365.example.com/":      true,
		"https://10.1.2.3.example.com/":       true,
		"https://0x7f.example.com/":           true,
		"https://xn--bcher-kva.example.com./": true,
		"https://[2606:4700::1111]/":          true,
	} {
		if err := CheckPublicURL(raw); (err == nil) != ok {
			t.Errorf("CheckPublicURL(%q) = %v, want ok=%v", raw, err, ok)
		}
	}
}

// A name in other letters is refused with the form that works.
func TestCheckPublicURL_SaysHowToWriteAName(t *testing.T) {
	err := CheckPublicURL("https://b\u00fccher.example.com/")
	if err == nil || !strings.Contains(err.Error(), "punycode form (xn--") {
		t.Errorf("%v, want the punycode form named", err)
	}
}

func TestPublicOnlyClient_RefusesPlainHTTP(t *testing.T) {
	c := newPublicOnlyClient(time.Second, guardedDialer{resolver: &tableResolver{}, dial: refuseDial(t)})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://203.0.113.10/", nil)
	resp, err := c.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("plain http: %v", err)
	}
}

// A redirect is refused before the next address is contacted, for a GET and
// for the POST that carries a client secret.
func TestPublicOnlyClient_RefusesRedirects(t *testing.T) {
	var hops int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops++
		http.Redirect(w, r, "https://203.0.113.99/next", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	withRoutes(t, nil)
	d := guardedDialer{resolver: &tableResolver{answers: map[string][]string{"example.com": {"203.0.113.10"}}},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "203.0.113.10:443" {
				t.Errorf("contacted %s", addr)
				return nil, errUnexpectedDial
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}}
	c := newPublicOnlyClient(5*time.Second, d, TrustOnly(pool))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		hops = 0
		req, _ := http.NewRequestWithContext(context.Background(), method, "https://example.com/token", nil)
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrRedirectRefused) || hops != 1 {
			t.Errorf("%s: err %v after %d requests", method, err, hops)
		}
	}
}

// A name on the operator's lookup list is the operator's: the proxy is not
// asked for it. A built-in public service still is, and a name that resolves
// is pinned as for every client.
func TestPublicOnlyClient_ProxyLookupListDoesNotCount(t *testing.T) {
	setPolicyForTest(t, &egressPolicy{env: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")}})
	r := mainProxy(t, "http://10.1.2.3:3128", func(s *RouteSettings) {
		s.ProxyLookup = []string{"*.corp.example"}
	})
	res := &tableResolver{answers: map[string][]string{"public.example.com": {"203.0.113.10"}, "inside.example.com": {"10.9.9.9"}}}
	base := guardedDialer{resolver: res, dial: refuseDial(t)}
	d := publicOnlyDialer(base)
	opts := clientOptions{class: ClassIdentity}

	if p, err := decide(t, r, base, opts, "https://login.corp.example/"); err != nil || p == "" {
		t.Fatalf("the list must keep working for other clients: %q %v", p, err)
	}
	var lookup *ProxyLookupError
	if p, err := decide(t, r, d, opts, "https://login.corp.example/"); p != "" || !errors.As(err, &lookup) {
		t.Errorf("name on the operator's list: %q %v", p, err)
	}
	if _, err := decide(t, r, d, opts, "https://inside.example.com/"); !errors.Is(err, ErrBlockedDestination) {
		t.Errorf("private answer behind a proxy: %v", err)
	}
	for raw, want := range map[string]string{
		"https://acme.okta.com/":      "acme.okta.com:443",
		"https://public.example.com/": "203.0.113.10:443",
	} {
		if p, err := decide(t, r, d, opts, raw); err != nil || p != want {
			t.Errorf("%s: %q %v, want %q", raw, p, err, want)
		}
	}
}

// The proxy itself may be on a private address: it is the operator's setting.
func TestPublicOnlyClient_ProxyMayBePrivate(t *testing.T) {
	fp := newFakeProxy(t, "200 Connection established")
	d := publicOnlyDialer(proxyDialer(fp))
	r := mainProxy(t, "http://10.1.2.3:3128")
	tr := buildProxiedTransport(newGuardedTransport(d), d, clientOptions{class: ClassIdentity}, r, r.routeFor(ClassIdentity), "https")
	c, err := tr.DialContext(context.Background(), "tcp", "203.0.113.60:443")
	if err != nil {
		t.Fatalf("tunnel through the private proxy refused: %v", err)
	}
	_ = c.Close()
}

// An address an organization entered counts apart: its failures are not the
// platform's sign-in providers failing. It still takes the route of the
// sign-in providers.
func TestPublicOnlyClient_CountsApart(t *testing.T) {
	identity := func() ClassStatus {
		for _, s := range EgressStatus() {
			if s.Class == ClassIdentity {
				return s
			}
		}
		t.Fatal("no figures for the sign-in providers")
		return ClassStatus{}
	}
	withRoutes(t, nil)
	before := identity()
	c := newPublicOnlyClient(time.Second, guardedDialer{resolver: &tableResolver{}, dial: refuseDial(t)})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://10.1.2.3/", nil)
	if resp, err := c.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a private address answered")
	}
	if after := identity(); after != before {
		t.Errorf("the platform's figures moved: %+v, before %+v", after, before)
	}
	statusMu.Lock()
	own := statusMap[ClassOrganizationIdentity]
	statusMu.Unlock()
	if own == nil || own.lastFail.IsZero() {
		t.Error("the failure is not counted in a class of its own")
	}
}

func TestOrganizationIdentity_TakesTheRouteOfSignInProviders(t *testing.T) {
	r := mainProxy(t, "http://10.1.2.3:3128", func(s *RouteSettings) {
		s.Default = RouteDirect
		s.Routes = map[Class]string{ClassIdentity: "main"}
	})
	if got, want := r.routeFor(ClassOrganizationIdentity), r.routeFor(ClassIdentity); got == nil || got != want {
		t.Errorf("route %v, want the one of the sign-in providers %v", got, want)
	}
	if !r.mayLookup(ClassOrganizationIdentity, "acme.okta.com") {
		t.Error("a built-in sign-in service must stay one")
	}
	if ClassOrganizationIdentity.Valid() {
		t.Error("it has no route setting of its own")
	}
}
