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
	"slices"
	"strings"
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
		tr = rt.proxiedTransport(routes, p, req.URL.Scheme)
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

// proxiedTransport returns the transport of proxy p under routes for the
// requests of one scheme (the scheme is part of the routing decision),
// building it on first use; a new route table drops the transports of the old
// one.
func (rt *routedTransport) proxiedTransport(routes *Routes, p *routeProxy, scheme string) *http.Transport {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.gen != routes.gen {
		for _, t := range rt.proxied {
			t.CloseIdleConnections()
		}
		rt.proxied = map[string]*http.Transport{}
		rt.gen = routes.gen
	}
	key := p.id + " " + scheme
	if t := rt.proxied[key]; t != nil {
		return t
	}
	t := buildProxiedTransport(rt.base, rt.dialer, rt.opts, routes, p, scheme)
	registerGuardedTransport(t)
	rt.proxied[key] = t
	return t
}

// buildProxiedTransport clones base and routes it through p. The transport
// itself never names a proxy (Proxy is nil): its dialer applies the guard to
// every destination and either dials it directly or opens a tunnel through p
// to the address the guard checked (dialThroughProxy). TLS then runs over
// the tunnel with the destination's own name, so certificate checks and the
// Host header are unchanged.
func buildProxiedTransport(base *http.Transport, d guardedDialer, opts clientOptions, routes *Routes, p *routeProxy, scheme string) *http.Transport {
	t := base.Clone()
	t.Proxy = nil
	t.DialTLSContext = nil
	proxyDial := d
	proxyDial.privateOK = true
	proxyDial.perRequest = false
	proxyDial.publicOnly = false
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
		}
		plan, err := planDestination(ctx, scheme, host, port, d, opts, routes)
		if err != nil {
			return nil, err
		}
		if plan.direct {
			return d.dialContext(ctx, network, addr)
		}
		// The name a refused address may be tried under: only one this
		// destination could have gone by had the server not resolved it.
		var name string
		if !plan.byName && net.ParseIP(host) == nil {
			if alt, err := planByName(scheme, host, addr, d, opts, routes); err == nil {
				name = alt.target
			}
		}
		return dialPlanned(ctx, proxyDial, routes, p, plan.target, name)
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

// dialPlanned opens the tunnel to target. A proxy that allows destinations
// by name refuses an address with 403: the destination is then tried once
// more by name (name, "" when it may not go by name), and while the proxy is
// remembered as deciding by name it is asked that way at once.
func dialPlanned(ctx context.Context, proxyDial guardedDialer, routes *Routes, p *routeProxy, target, name string) (net.Conn, error) {
	if name == "" {
		return dialThroughProxy(ctx, proxyDial, routes, p, target)
	}
	if p.decidesByName() {
		return dialThroughProxy(ctx, proxyDial, routes, p, name)
	}
	conn, err := dialThroughProxy(ctx, proxyDial, routes, p, target)
	var refused *ProxyRefusedError
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden {
		return conn, err
	}
	if conn, err = dialThroughProxy(ctx, proxyDial, routes, p, name); err == nil {
		p.rememberByName()
	}
	return conn, err
}

// proxyConnectTimeout bounds the tunnel set-up when the request has no
// deadline of its own.
const proxyConnectTimeout = 30 * time.Second

// dialThroughProxy opens a tunnel through p to target: HTTP CONNECT for an
// http or https proxy (TLS to an https proxy, trusting the CA bundle as
// well), SOCKS5 CONNECT for a socks5 proxy. Only the proxy's own address may
// be private (proxyDial).
func dialThroughProxy(ctx context.Context, proxyDial guardedDialer, routes *Routes, p *routeProxy, target string) (net.Conn, error) {
	if p.held {
		return nil, ErrRouteHeld
	}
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
		return nil, &ProxyRefusedError{Status: resp.StatusCode, Schemes: signInSchemes(resp)}
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// signInSchemes names the sign-in methods of a 407, from a fixed list.
func signInSchemes(resp *http.Response) []string {
	if resp.StatusCode != http.StatusProxyAuthRequired {
		return nil
	}
	var out []string
	for _, header := range resp.Header.Values("Proxy-Authenticate") {
		for _, challenge := range strings.Split(header, ",") {
			word, _, _ := strings.Cut(strings.TrimSpace(challenge), " ")
			for _, known := range []string{schemeBasic, "Digest", schemeNegotiate, schemeNTLM} {
				if strings.EqualFold(word, known) && !slices.Contains(out, known) {
					out = append(out, known)
				}
			}
		}
	}
	return out
}

// Proxy sign-in methods.
const (
	schemeBasic     = "Basic"
	schemeNegotiate = "Negotiate"
	schemeNTLM      = "NTLM"
)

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
	// Schemes are the sign-in methods a 407 named, from a fixed list of
	// names; never the header's own text.
	Schemes []string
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
