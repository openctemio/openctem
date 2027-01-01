package httpsec

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// baseOf returns the direct transport of a guarded client.
func baseOf(c *http.Client) (*http.Transport, bool) {
	rt, ok := c.Transport.(*routedTransport)
	if !ok {
		return nil, false
	}
	return rt.base, true
}

func mustBase(t *testing.T, c *http.Client) *http.Transport {
	t.Helper()
	tr, ok := baseOf(c)
	if !ok {
		t.Fatalf("transport is %T", c.Transport)
	}
	return tr
}

func mustRoutes(t *testing.T, s RouteSettings) *Routes {
	t.Helper()
	r, err := CompileRoutes(s)
	if err != nil {
		t.Fatalf("CompileRoutes: %v", err)
	}
	return r
}

// withRoutes installs r for the test and restores the routes in force.
func withRoutes(t *testing.T, r *Routes) {
	t.Helper()
	prev := CurrentRoutes()
	currentRoutesPtr.Store(r)
	t.Cleanup(func() { currentRoutesPtr.Store(prev) })
}

func mainProxy(t *testing.T, raw string, extra ...func(*RouteSettings)) *Routes {
	t.Helper()
	s := RouteSettings{Proxies: []RouteProxy{{ID: "main", URL: raw, Username: "proxyuser", Password: "s3cr3t-pw"}}, Default: "main"}
	for _, f := range extra {
		f(&s)
	}
	return mustRoutes(t, s)
}

func TestCompileRoutesRefusesBadSettings(t *testing.T) {
	cases := map[string]RouteSettings{
		"scheme":          {Proxies: []RouteProxy{{ID: "main", URL: "ftp://proxy.example.com:21"}}},
		"credentials":     {Proxies: []RouteProxy{{ID: "main", URL: "http://u:p@proxy.example.com:3128"}}},
		"path":            {Proxies: []RouteProxy{{ID: "main", URL: "http://proxy.example.com:3128/x"}}},
		"metadata":        {Proxies: []RouteProxy{{ID: "main", URL: "http://169.254.169.254:80"}}},
		"loopback":        {Proxies: []RouteProxy{{ID: "main", URL: "http://127.0.0.1:3128"}}},
		"metadata name":   {Proxies: []RouteProxy{{ID: "main", URL: "http://metadata.google.internal:80"}}},
		"bad id":          {Proxies: []RouteProxy{{ID: "Main Proxy", URL: "http://proxy.example.com:3128"}}},
		"reserved id":     {Proxies: []RouteProxy{{ID: "direct", URL: "http://proxy.example.com:3128"}}},
		"duplicate id":    {Proxies: []RouteProxy{{ID: "a", URL: "http://proxy.example.com:1"}, {ID: "a", URL: "http://proxy.example.com:2"}}},
		"unknown default": {Default: "nope"},
		"unknown route":   {Routes: map[Class]string{ClassAI: "nope"}},
		"unknown class":   {Routes: map[Class]string{"printers": RouteDirect}},
		"user colon":      {Proxies: []RouteProxy{{ID: "main", URL: "http://proxy.example.com:3128", Username: "a:b"}}},
		"no-proxy entry":  {NoProxy: []string{"bad host!"}},
		"lookup address":  {ProxyLookup: []string{"203.0.113.7"}},
		"ca not pem":      {CABundle: []byte("hello")},
		"bad port":        {Proxies: []RouteProxy{{ID: "main", URL: "http://proxy.example.com:99999"}}},
	}
	for name, s := range cases {
		if _, err := CompileRoutes(s); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "u:p@") {
			t.Errorf("%s: error repeats the credentials: %v", name, err)
		}
	}
	// The console shows this text: it must say where a proxy may be.
	if _, err := CompileRoutes(cases["loopback"]); err == nil || !strings.Contains(err.Error(), "use the proxy's address on your network") {
		t.Errorf("loopback proxy: %v", err)
	}
	if _, err := CompileRoutes(RouteSettings{Proxies: []RouteProxy{{ID: "main", URL: "socks5://proxy.example.com"}}}); err != nil {
		t.Errorf("socks5 refused: %v", err)
	}
}

func TestRoutesPerClass(t *testing.T) {
	r := mustRoutes(t, RouteSettings{
		Proxies: []RouteProxy{{ID: "main", URL: "http://proxy.example.com:3128"}, {ID: "ai", URL: "https://ai-proxy.example.com"}},
		Default: "main",
		Routes:  map[Class]string{ClassAI: "ai", ClassIdentity: RouteDirect, ClassTicketing: RouteDefault},
	})
	got := map[Class]string{}
	for _, v := range r.Views() {
		got[v.Class] = v.Proxy
	}
	want := map[Class]string{ClassAI: "https://ai-proxy.example.com", ClassIdentity: "", ClassTicketing: "http://proxy.example.com:3128",
		ClassSourceControl: "http://proxy.example.com:3128", ClassOther: "http://proxy.example.com:3128"}
	for c, w := range want {
		if got[c] != w {
			t.Errorf("%s routed to %q, want %q", c, got[c], w)
		}
	}
	if a := r.routeFor(ClassAI).addr; a != "ai-proxy.example.com:443" {
		t.Errorf("https proxy addr %q", a)
	}
	var nilRoutes *Routes
	if nilRoutes.routeFor(ClassAI) != nil || nilRoutes.Source() != RouteSourceNone {
		t.Error("nil routes must be direct")
	}
}

func TestEnvRoutes(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	r, _, err := EnvRoutesFrom(env(nil))
	if err != nil || r != nil {
		t.Fatalf("empty env: %v %v", r, err)
	}
	r, _, err = EnvRoutesFrom(env(map[string]string{"HTTPS_PROXY": "http://envuser:envpw@proxy.example.com:3128", "NO_PROXY": "git.example.com"}))
	if err != nil {
		t.Fatal(err)
	}
	if r.Source() != RouteSourceEnvironment || r.routeFor(ClassSourceControl) == nil || r.routeFor(ClassAI).display != "http://proxy.example.com:3128" {
		t.Fatalf("HTTPS_PROXY must route every class: %+v", r.Views())
	}
	if u := r.routeFor(ClassAI).url; u.User == nil || u.User.Username() != "envuser" {
		t.Fatalf("credentials lost: %v", u.Redacted())
	}
	r, _, _ = EnvRoutesFrom(env(map[string]string{EnvEgressProxy: "http://a.example.com:1", "HTTPS_PROXY": "http://b.example.com:2"}))
	if r.routeFor(ClassOther).display != "http://a.example.com:1" {
		t.Fatal("OPENCTEM_EGRESS_PROXY must win over HTTPS_PROXY")
	}
	r, _, _ = EnvRoutesFrom(env(map[string]string{EnvFeedProxy: "https://feed-proxy.example.com:8443"}))
	if r.routeFor(ClassPublicData) == nil || r.routeFor(ClassNotifications) != nil {
		t.Fatal("the legacy feed proxy routes public data only")
	}
	if _, _, err := EnvRoutesFrom(env(map[string]string{"HTTPS_PROXY": "ftp://user:topsecret@proxy.example.com"})); err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("bad env proxy: %v", err)
	}
	if err := ValidateEnvRoutes(env(map[string]string{EnvFeedProxy: "socks4://proxy.example.com"})); err == nil {
		t.Fatal("bad feed proxy accepted")
	}
}

// decide runs the guard for raw and returns the proxy target ("" for a
// direct dial).
func decide(t *testing.T, r *Routes, d guardedDialer, opts clientOptions, raw string) (string, error) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	dec, err := planDestination(context.Background(), u.Scheme, u.Hostname(), port, d, opts, r)
	if err != nil || dec.direct {
		return "", err
	}
	return dec.target, nil
}

// The guard judges every destination before the proxy sees it.
func TestDecideProxyGuard(t *testing.T) {
	r := mainProxy(t, "http://10.1.2.3:3128", func(s *RouteSettings) {
		s.NoProxy = []string{".internal.example", "mirror.example.org"}
		s.ProxyLookup = []string{"*.git.example.net"}
	})
	res := &tableResolver{answers: map[string][]string{
		"public.example.com": {"203.0.113.10"},
		"inside.example.com": {"10.20.30.40"},
		"meta.example.com":   {"169.254.169.254"},
		"mixed.example.com":  {"203.0.113.11", "127.0.0.1"},
	}}
	d := guardedDialer{resolver: res, dial: refuseDial(t)}
	org := clientOptions{class: ClassSourceControl}
	platform := clientOptions{class: ClassPublicData, platform: true}

	// A name the server resolves goes to the proxy as the checked address
	// (pinned); only an allowed unresolvable name goes by name.
	proxied := []struct {
		opts   clientOptions
		url    string
		target string
	}{
		{org, "https://public.example.com/x", "203.0.113.10:443"},
		{org, "https://203.0.113.50/x", "203.0.113.50:443"},
		{org, "http://public.example.com/plain", "203.0.113.10:80"},
		{platform, "https://feed.unknown.example/x", "feed.unknown.example:443"},
		{org, "https://api.github.com/repos", "api.github.com:443"},         // known service, unresolvable here
		{org, "https://code.git.example.net/x", "code.git.example.net:443"}, // administrator's lookup list
	}
	for _, c := range proxied {
		target, err := decide(t, r, d, c.opts, c.url)
		if err != nil || target != c.target {
			t.Errorf("%s: want the proxy to %s, got %q %v", c.url, c.target, target, err)
		}
	}
	for _, raw := range []string{"https://169.254.169.254/latest/meta-data", "https://meta.example.com/",
		"https://metadata.google.internal/", "https://[fd00:ec2::254]/", "https://10.0.0.7/",
		"https://inside.example.com/", "https://mixed.example.com/", "https://[::ffff:169.254.169.254]/"} {
		if p, err := decide(t, r, d, org, raw); !errors.Is(err, ErrBlockedDestination) {
			t.Errorf("%s: want ErrBlockedDestination, got %q %v", raw, p, err)
		}
	}
	// An organization-chosen name the server cannot resolve and that is not
	// on any list never reaches the proxy; to the organization it reads as a
	// name that does not resolve.
	p, err := decide(t, r, d, org, "https://secret.corp.example/")
	var lookup *ProxyLookupError
	if p != "" || !errors.As(err, &lookup) || !errors.Is(err, ErrUnresolvable) {
		t.Fatalf("unlisted unresolvable name: %q %v", p, err)
	}
	if ClassifyEgress(err) != EgressLookupNotAllowed || ClassifyOutbound(err).Kind != OutboundUnreachable {
		t.Fatalf("classification: %s %s", ClassifyEgress(err), ClassifyOutbound(err).Kind)
	}
	// A known service of another class is not enough.
	if _, err := decide(t, r, d, clientOptions{class: ClassTicketing}, "https://api.github.com/"); !errors.As(err, &lookup) {
		t.Fatalf("known service leaked across classes: %v", err)
	}
	// Reach-directly entries and loopback names take the guarded direct dial.
	for _, raw := range []string{"https://a.internal.example/", "https://mirror.example.org/", "https://localhost/", "https://127.0.0.1/"} {
		if p, err := decide(t, r, d, org, raw); p != "" || err != nil {
			t.Errorf("%s: want direct, got %q %v", raw, p, err)
		}
	}
}

// Addresses the installation opened go directly, never through the proxy.
func TestDecideProxyPrivateGoesDirect(t *testing.T) {
	r := mainProxy(t, "http://10.1.2.3:3128")
	res := &tableResolver{answers: map[string][]string{"llm.internal.example": {"10.9.9.9"}}}
	d := guardedDialer{resolver: res, privateOK: true, dial: refuseDial(t)}
	for _, raw := range []string{"https://llm.internal.example/v1", "https://10.9.9.9/v1"} {
		if p, err := decide(t, r, d, clientOptions{class: ClassAI, platform: true}, raw); p != "" || err != nil {
			t.Errorf("%s: want direct, got %q %v", raw, p, err)
		}
	}
	// The per-request client without the installation mark stays strict.
	strict := guardedDialer{resolver: res, perRequest: true, dial: refuseDial(t)}
	if _, err := decide(t, r, strict, clientOptions{class: ClassSourceControl}, "https://llm.internal.example/"); !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("strict client reached a private answer: %v", err)
	}
}

// The proxy may be on a private address; any other private destination
// dialed directly stays blocked.
func TestProxiedTransportDialPolicy(t *testing.T) {
	fp := newFakeProxy(t, "200 Connection established")
	var dialed []string
	d := proxyDialer(fp)
	inner := d.dial
	d.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return inner(ctx, network, addr)
	}
	r := mainProxy(t, "http://10.1.2.3:3128")
	tr := buildProxiedTransport(newGuardedTransport(d), d, clientOptions{class: ClassOther}, r, r.routeFor(ClassOther), "https")
	if c, err := tr.DialContext(context.Background(), "tcp", "203.0.113.60:443"); err != nil {
		t.Fatalf("tunnel through the private proxy refused: %v", err)
	} else {
		_ = c.Close()
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "10.1.2.3:443"); !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("a private non-proxy address must stay blocked: %v", err)
	}
	if len(dialed) != 1 || dialed[0] != "10.1.2.3:3128" {
		t.Fatalf("dialed %v", dialed)
	}
}

// fakeProxy answers one CONNECT with status and records what it saw.
type fakeProxy struct {
	ln     net.Listener
	mu     sync.Mutex
	target string
	auth   string
}

func newFakeProxy(t *testing.T, status string) *fakeProxy {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	fp := &fakeProxy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(c))
			if err == nil {
				fp.mu.Lock()
				fp.target, fp.auth = req.Method+" "+req.Host, req.Header.Get("Proxy-Authorization")
				fp.mu.Unlock()
				_, _ = c.Write([]byte("HTTP/1.1 " + status + "\r\nContent-Length: 0\r\n\r\n"))
			}
			_ = c.Close()
		}
	}()
	return fp
}

// proxyDialer makes "10.1.2.3:3128" reach the fake proxy.
func proxyDialer(fp *fakeProxy) guardedDialer {
	return guardedDialer{resolver: &tableResolver{}, dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "10.1.2.3:3128" {
			return nil, errors.New("unexpected dial " + addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, fp.ln.Addr().String())
	}}
}

// End to end: CONNECT for the destination with the proxy credentials; a 407
// is named as a proxy sign-in problem and no error carries the password.
func TestRoutedClientConnect(t *testing.T) {
	fp := newFakeProxy(t, "407 Proxy Authentication Required")
	withRoutes(t, mainProxy(t, "http://10.1.2.3:3128"))
	c := newSafeHTTPClient(3*time.Second, proxyDialer(fp), ForClass(ClassTicketing))
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://203.0.113.20/rest/api?sig=x", nil)
	resp, err := c.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("want the proxy's refusal")
	}
	if strings.Contains(err.Error(), "s3cr3t-pw") {
		t.Fatalf("error carries the proxy password: %v", err)
	}
	if got := ClassifyEgress(err); got != EgressProxyAuth {
		t.Fatalf("classified %s (%v)", got, err)
	}
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if fp.target != "CONNECT 203.0.113.20:443" || !strings.HasPrefix(fp.auth, "Basic ") {
		t.Fatalf("proxy saw %q auth %q", fp.target, fp.auth)
	}
}

// A class routed directly never touches the proxy, and a route change
// applies to the next request without rebuilding the client.
func TestRoutedClientHotSwap(t *testing.T) {
	fp := newFakeProxy(t, "403 Forbidden")
	direct := mustRoutes(t, RouteSettings{Proxies: []RouteProxy{{ID: "main", URL: "http://10.1.2.3:3128"}}, Default: "main",
		Routes: map[Class]string{ClassIdentity: RouteDirect}})
	withRoutes(t, direct)
	var directDials []string
	d := proxyDialer(fp)
	inner := d.dial
	d.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "10.1.2.3:3128" {
			directDials = append(directDials, addr)
			return nil, errors.New("no route")
		}
		return inner(ctx, network, addr)
	}
	c := newSafeHTTPClient(3*time.Second, d, ForClass(ClassIdentity))
	get := func() error {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://203.0.113.30/.well-known/openid-configuration", nil)
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(); err == nil || len(directDials) != 1 {
		t.Fatalf("identity not direct: %v %v", err, directDials)
	}
	SetRoutes(mainProxy(t, "http://10.1.2.3:3128"))
	err := get()
	var refused *ProxyRefusedError
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden {
		t.Fatalf("after the swap identity must go through the proxy: %v", err)
	}
	if ClassifyEgress(err) != EgressProxyRefused {
		t.Fatalf("classified %s", ClassifyEgress(err))
	}
}

func TestRoutedClientProxyUnreachable(t *testing.T) {
	withRoutes(t, mainProxy(t, "http://10.1.2.3:3128"))
	d := guardedDialer{resolver: &tableResolver{}, dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}}
	c := newSafeHTTPClient(3*time.Second, d, ForClass(ClassAI))
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://203.0.113.40/v1", nil)
	resp, err := c.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("want an error")
	}
	var unreachable *ProxyUnreachableError
	if !errors.As(err, &unreachable) || ClassifyEgress(err) != EgressProxyUnreachable || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("got %v", err)
	}
}

func testCAPEM(t *testing.T, isCA bool) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Inspection CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The CA bundle is trusted on proxied connections only.
func TestCABundleScopedToProxiedRoutes(t *testing.T) {
	r := mainProxy(t, "http://10.1.2.3:3128", func(s *RouteSettings) { s.CABundle = testCAPEM(t, true) })
	if infos := r.CACerts(); len(infos) != 1 || infos[0].Subject != "CN=Inspection CA" || len(infos[0].SHA256) != 64 {
		t.Fatalf("CA info %+v", infos)
	}
	base := newGuardedTransport(defaultDialer)
	tr := buildProxiedTransport(base, defaultDialer, clientOptions{class: ClassOther}, r, r.routeFor(ClassOther), "https")
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil {
		t.Fatal("proxied transport does not trust the bundle")
	}
	if base.TLSClientConfig != nil {
		t.Fatal("the direct transport must keep the system roots")
	}
	if _, err := CompileRoutes(RouteSettings{CABundle: testCAPEM(t, false)}); err == nil {
		t.Fatal("a leaf certificate accepted as a CA")
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})
	if _, err := CompileRoutes(RouteSettings{CABundle: key}); err == nil {
		t.Fatal("a private key accepted in the bundle")
	}
}

func TestRedactAndStatus(t *testing.T) {
	r := mainProxy(t, "http://10.1.2.3:3128")
	err := redactError(r, errors.New("proxyconnect: http://proxyuser:s3cr3t-pw@10.1.2.3:3128 refused"))
	if strings.Contains(err.Error(), "s3cr3t-pw") || errors.Unwrap(err) == nil {
		t.Fatalf("not redacted: %v", err)
	}
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	prevNow := statusNow
	statusNow = func() time.Time { return now }
	t.Cleanup(func() { statusNow = prevNow })
	statusMu.Lock()
	delete(statusMap, ClassImports)
	statusMu.Unlock()
	recordOutcome(ClassImports, nil)
	recordOutcome(ClassImports, &ProxyRefusedError{Status: 407})
	recordOutcome(ClassImports, context.Canceled)
	now = now.Add(25 * time.Hour)
	recordOutcome(ClassImports, nil)
	for _, s := range EgressStatus() {
		if s.Class != ClassImports {
			continue
		}
		if s.OK24h != 1 || s.Failed24h != 0 || s.LastProblem != string(EgressProxyAuth) || !s.LastSuccess.Equal(now) {
			t.Fatalf("status %+v", s)
		}
	}
}

func TestProbeRoute(t *testing.T) {
	fp := newFakeProxy(t, "407 Proxy Authentication Required")
	r := mainProxy(t, "http://10.1.2.3:3128")
	prev := defaultDialer
	defaultDialer = proxyDialer(fp)
	t.Cleanup(func() { defaultDialer = prev })
	res, err := ProbeRoute(context.Background(), r, ClassAI, false, "https://203.0.113.60/v1/models")
	if err != nil || res.Problem != EgressProxyAuth || res.Route != "http://10.1.2.3:3128" {
		t.Fatalf("probe %+v %v", res, err)
	}
	res, _ = ProbeRoute(context.Background(), r, ClassAI, false, "https://never.resolves.example/")
	if res.Problem != EgressLookupNotAllowed {
		t.Fatalf("unlisted name: %+v", res)
	}
	for _, bad := range []string{"http://203.0.113.60/", "ftp://x", "https://u:p@203.0.113.60/", ""} {
		if _, err := ProbeRoute(context.Background(), r, ClassAI, false, bad); !errors.Is(err, ErrProbeURL) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, c := range Classes() {
		if !strings.HasPrefix(DefaultProbeURL(c), "https://") {
			t.Errorf("%s has no probe URL", c)
		}
	}
}

// tunnelProxy answers CONNECT with 200 and pipes the tunnel to upstream,
// recording each CONNECT target.
func tunnelProxy(t *testing.T, upstream string) (*fakeProxy, func() []string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	fp := &fakeProxy{ln: ln}
	var targets []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				fp.mu.Lock()
				targets = append(targets, req.Method+" "+req.Host)
				fp.mu.Unlock()
				up, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", upstream)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return fp, func() []string {
		fp.mu.Lock()
		defer fp.mu.Unlock()
		return append([]string(nil), targets...)
	}
}

// A name the server resolves is pinned: the proxy is asked for the checked
// address, so it cannot resolve the name again to an internal one, while
// TLS (server name, certificate) and the Host header keep the name. An
// allowed unresolvable name still goes by name; any other unresolvable
// name never reaches the proxy.
func TestRoutedClientPinsResolvedNames(t *testing.T) {
	var mu sync.Mutex
	var sni, host string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		host = r.Host
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		sni = h.ServerName
		mu.Unlock()
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	fp, targets := tunnelProxy(t, srv.Listener.Addr().String())
	r := mainProxy(t, "http://10.1.2.3:3128", func(s *RouteSettings) { s.CABundle = caPEM })
	withRoutes(t, r)
	d := proxyDialer(fp)
	d.resolver = &tableResolver{answers: map[string][]string{"example.com": {"203.0.113.70"}}}
	get := func(class Class, raw string) error {
		c := newSafeHTTPClient(3*time.Second, d, ForClass(class))
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(ClassNotifications, "https://example.com/hook"); err != nil {
		t.Fatalf("pinned request: %v", err)
	}
	if got := targets(); len(got) != 1 || got[0] != "CONNECT 203.0.113.70:443" {
		t.Fatalf("proxy was asked for %v, want the checked address", got)
	}
	mu.Lock()
	gotSNI, gotHost := sni, host
	mu.Unlock()
	if gotSNI != "example.com" || gotHost != "example.com" {
		t.Fatalf("server name %q, Host %q: want the destination's name", gotSNI, gotHost)
	}
	// A known service of the class the server cannot resolve: by name (the
	// test upstream's certificate does not name it, so TLS fails after the
	// tunnel; only the CONNECT matters here).
	_ = get(ClassSourceControl, "https://api.github.com/repos")
	if got := targets(); len(got) != 2 || got[1] != "CONNECT api.github.com:443" {
		t.Fatalf("known service: proxy was asked for %v", got)
	}
	// Any other name the server cannot resolve never reaches the proxy.
	err := get(ClassNotifications, "https://secret.corp.example/hook")
	var lookup *ProxyLookupError
	if !errors.As(err, &lookup) || len(targets()) != 2 {
		t.Fatalf("unlisted unresolvable name: %v, proxy saw %v", err, targets())
	}
}
