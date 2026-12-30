package httpsec

// The routed transport of every guarded client: per request it reads the
// routes in force (egress.go) and sends the request directly through the
// guard or through the class's proxy. Design:
// docs/architecture/outbound-requests.md, "Outbound proxy".

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// routedTransport is the http.RoundTripper of a guarded client.
type routedTransport struct {
	opts clientOptions
	// base is the direct, guarded transport (every per-client setting:
	// timeouts, keep-alives).
	base   *http.Transport
	dialer guardedDialer

	mu      sync.Mutex
	gen     uint64
	proxied map[string]*http.Transport
}

func newRoutedTransport(base *http.Transport, d guardedDialer, opts clientOptions) *routedTransport {
	return &routedTransport{opts: opts, base: base, dialer: d}
}

// RoundTrip implements http.RoundTripper.
func (rt *routedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.dialer.publicOnly && req.URL.Scheme != schemeHTTPS {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
	}
	routes := CurrentRoutes()
	if rt.opts.fixed {
		routes = rt.opts.routes
	}
	p := routes.routeFor(rt.opts.class)
	var tr http.RoundTripper = rt.base
	if p != nil {
		tr = rt.proxiedTransport(routes, p)
	}
	resp, err := tr.RoundTrip(req)
	if !rt.opts.fixed {
		recordOutcome(rt.opts.class, err)
	}
	if err != nil && p != nil {
		err = redactError(routes, err)
	}
	return resp, err
}

// CloseIdleConnections closes the idle connections of every route.
func (rt *routedTransport) CloseIdleConnections() {
	rt.base.CloseIdleConnections()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, t := range rt.proxied {
		t.CloseIdleConnections()
	}
}

// proxiedTransport returns the transport of proxy p under routes, building
// it on first use; a new route table drops the transports of the old one.
func (rt *routedTransport) proxiedTransport(routes *Routes, p *routeProxy) *http.Transport {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.gen != routes.gen {
		for _, t := range rt.proxied {
			t.CloseIdleConnections()
		}
		rt.proxied = map[string]*http.Transport{}
		rt.gen = routes.gen
	}
	if t := rt.proxied[p.id]; t != nil {
		return t
	}
	t := buildProxiedTransport(rt.base, rt.dialer, rt.opts, routes, p)
	registerGuardedTransport(t)
	rt.proxied[p.id] = t
	return t
}

// buildProxiedTransport clones base and routes it through p. The transport
// itself never names a proxy (Proxy is nil): its dialer applies the guard to
// every destination and either dials it directly or opens a tunnel through p
// to the address the guard checked (dialThroughProxy). TLS then runs over
// the tunnel with the destination's own name, so certificate checks and the
// Host header are unchanged.
func buildProxiedTransport(base *http.Transport, d guardedDialer, opts clientOptions, routes *Routes, p *routeProxy) *http.Transport {
	t := base.Clone()
	t.Proxy = nil
	t.DialTLSContext = nil
	proxyDial := d
	proxyDial.privateOK = true
	proxyDial.perRequest = false
	proxyDial.publicOnly = false
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dec, err := decideRoute(ctx, addr, d, opts, routes)
		if err != nil {
			return nil, err
		}
		if dec.direct {
			return d.dialContext(ctx, network, addr)
		}
		return dialThroughProxy(ctx, proxyDial, routes, p, dec.target)
	}
	// A custom dialer turns HTTP/2 off unless asked for.
	t.ForceAttemptHTTP2 = true
	if routes.roots != nil && opts.trust == nil {
		// The CA bundle is trusted on proxied connections only: the TLS to
		// an https proxy and the end-to-end TLS through it.
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if base.TLSClientConfig != nil {
			cfg = base.TLSClientConfig.Clone()
		}
		cfg.RootCAs = routes.roots
		t.TLSClientConfig = cfg
	}
	return t
}

// routeDecision is where one destination goes: directly (through the
// guard), or through the proxy to target.
type routeDecision struct {
	direct bool
	// target is the host:port the proxy is asked to connect to: the
	// address the guard checked, or the name only when the server cannot
	// resolve it and the client may let the proxy look it up.
	target string
}

// decideRoute applies the guard to a destination (host:port) before any
// proxy sees it.
//
//   - a destination on the reach-directly list, or a loopback name: direct
//     (the guard decides; it refuses loopback);
//   - a dangerous name or a blocked address literal: refused;
//   - a name with any blocked local answer: refused;
//   - a private address or a name with a private local answer (a range the
//     installation opened): direct, so internal services never go out
//     through the proxy;
//   - a name with public local answers: through the proxy to the first
//     checked address (pinned), never to the name, so the proxy cannot
//     resolve it again to another address (rebinding, split-horizon DNS);
//   - a name the server cannot resolve: through the proxy by name, only for
//     a platform-chosen client or a name the class may look up (known
//     services and the administrator's list); otherwise refused.
func decideRoute(ctx context.Context, addr string, d guardedDialer, opts clientOptions, routes *Routes) (routeDecision, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return routeDecision{}, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
	}
	if m, err := routes.noProxy(&url.URL{Scheme: schemeHTTPS, Host: addr}); err != nil || m == nil {
		return routeDecision{direct: true}, nil //nolint:nilerr // a reach-directly match: the guarded direct dial decides
	}
	if isDangerousHost(host) {
		return routeDecision{}, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
	}
	blocked := func(ip net.IP) bool { return isIPBlocked(ip, d.privateOK) }
	if d.publicOnly || (d.perRequest && !instancePrivateAllowed(ctx)) {
		blocked = isIPBlockedStrict
	}
	if ip := net.ParseIP(host); ip != nil {
		if blocked(ip) {
			return routeDecision{}, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
		}
		if IsPrivateIP(ip) {
			return routeDecision{direct: true}, nil
		}
		return routeDecision{target: net.JoinHostPort(ip.String(), port)}, nil
	}
	lctx, cancel := context.WithTimeout(ctx, proxyResolveTimeout)
	defer cancel()
	ips, err := resolveSafeIPsWith(lctx, d.resolver, host, blocked)
	if errors.Is(err, ErrUnresolvable) {
		lookup := routes
		if d.publicOnly {
			lookup = nil // the built-in services only, not the operator's list
		}
		if (opts.platform && !d.publicOnly) || lookup.mayLookup(opts.class, host) {
			return routeDecision{target: addr}, nil
		}
		return routeDecision{}, &ProxyLookupError{Host: host}
	}
	if err != nil {
		return routeDecision{}, fmt.Errorf("ssrf guard: %w", err)
	}
	for _, ip := range ips {
		if IsPrivateIP(ip) {
			return routeDecision{direct: true}, nil
		}
	}
	return routeDecision{target: net.JoinHostPort(ips[0].String(), port)}, nil
}

// proxyConnectTimeout bounds the tunnel set-up when the request has no
// deadline of its own.
const proxyConnectTimeout = 30 * time.Second

// dialThroughProxy opens a tunnel through p to target: HTTP CONNECT for an
// http or https proxy (TLS to an https proxy, trusting the CA bundle as
// well), SOCKS5 CONNECT for a socks5 proxy. Only the proxy's own address may
// be private (proxyDial).
func dialThroughProxy(ctx context.Context, proxyDial guardedDialer, routes *Routes, p *routeProxy, target string) (net.Conn, error) {
	if p.url.Scheme == schemeSOCKS5 {
		return dialSOCKS5(ctx, proxyDial, p, target)
	}
	conn, err := dialProxy(ctx, proxyDial, p.addr)
	if err != nil {
		return nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(proxyConnectTimeout)
	}
	_ = conn.SetDeadline(deadline)
	if p.url.Scheme == schemeHTTPS {
		tc := tls.Client(conn, &tls.Config{ServerName: p.url.Hostname(), RootCAs: routes.roots, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
	if u := p.url.User; u != nil {
		pw, _ := u.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)))
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, &ProxyUnreachableError{Err: err}
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, &ProxyUnreachableError{Err: err}
	}
	_ = resp.Body.Close()
	// A proxy that answers CONNECT with anything but 200 refused the
	// destination (a rule, a sign-in it wants): named apart from a host that
	// cannot be reached.
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, &ProxyRefusedError{Status: resp.StatusCode}
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// dialProxy dials the proxy itself; a failure is a proxy that cannot be
// reached (a refused proxy address stays a guard refusal).
func dialProxy(ctx context.Context, proxyDial guardedDialer, addr string) (net.Conn, error) {
	conn, err := proxyDial.dialContext(ctx, "tcp", addr)
	if err != nil && !errors.Is(err, ErrBlockedDestination) {
		err = &ProxyUnreachableError{Err: err}
	}
	return conn, err
}

// proxyContextDialer dials a SOCKS5 proxy through the guard.
type proxyContextDialer struct{ d guardedDialer }

func (pd proxyContextDialer) Dial(network, addr string) (net.Conn, error) {
	return pd.DialContext(context.Background(), network, addr)
}

func (pd proxyContextDialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	return dialProxy(ctx, pd.d, addr)
}

// dialSOCKS5 connects to target through a SOCKS5 proxy (an address target
// is sent as an address, a name as a name).
func dialSOCKS5(ctx context.Context, proxyDial guardedDialer, p *routeProxy, target string) (net.Conn, error) {
	var auth *proxy.Auth
	if u := p.url.User; u != nil {
		pw, _ := u.Password()
		auth = &proxy.Auth{User: u.Username(), Password: pw}
	}
	sd, err := proxy.SOCKS5("tcp", p.addr, auth, proxyContextDialer{d: proxyDial})
	if err != nil {
		return nil, err
	}
	cd, ok := sd.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("socks5 dialer without context")
	}
	return cd.DialContext(ctx, "tcp", target)
}

// bufferedConn keeps bytes the proxy sent after its CONNECT answer.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// proxyResolveTimeout bounds the local look-up of a proxied destination.
const proxyResolveTimeout = 3 * time.Second

// ProxyLookupError: an organization-chosen name the server cannot resolve
// that is not on the list of names the proxy may look up. It is an
// unresolvable destination to the organization (errors.Is ErrUnresolvable).
type ProxyLookupError struct {
	Host string
}

func (e *ProxyLookupError) Error() string {
	return "this server cannot look up the name, and it is not on the list of names the proxy may look up"
}

// Unwrap makes the refusal an unresolvable destination.
func (e *ProxyLookupError) Unwrap() error { return ErrUnresolvable }

// ProxyRefusedError: a proxy answered the CONNECT request with a status
// other than 200 (it refused the destination or wants a sign-in).
type ProxyRefusedError struct {
	Status int
}

func (e *ProxyRefusedError) Error() string {
	return fmt.Sprintf("the proxy refused the connection (status %d)", e.Status)
}

// ProxyUnreachableError: the proxy itself could not be reached.
type ProxyUnreachableError struct {
	Err error
}

func (e *ProxyUnreachableError) Error() string {
	return "the proxy cannot be reached: " + e.Err.Error()
}

func (e *ProxyUnreachableError) Unwrap() error { return e.Err }

// redactedError is an error whose text lost the proxy credentials.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

func redactError(routes *Routes, err error) error {
	if msg := routes.redact(err.Error()); msg != err.Error() {
		return &redactedError{msg: msg, err: err}
	}
	return err
}

// canonicalAddr is the host:port the transport dials for a proxy URL.
func canonicalAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case schemeHTTPS:
			port = "443"
		case schemeSOCKS5:
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}
