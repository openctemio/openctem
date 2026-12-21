package httpsec

// The routed transport of every guarded client: per request it reads the
// routes in force (egress.go) and sends the request directly through the
// guard or through the class's proxy. Design:
// docs/architecture/outbound-requests.md, "Outbound proxy".

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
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

// buildProxiedTransport clones base and routes it through p.
func buildProxiedTransport(base *http.Transport, d guardedDialer, opts clientOptions, routes *Routes, p *routeProxy) *http.Transport {
	t := base.Clone()
	proxyDial := d
	proxyDial.privateOK = true
	proxyDial.perRequest = false
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		return decideProxy(req, d, opts, routes, p)
	}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == p.addr {
			conn, err := proxyDial.dialContext(ctx, network, addr)
			if err != nil && !errors.Is(err, ErrBlockedDestination) {
				err = &ProxyUnreachableError{Err: err}
			}
			return conn, err
		}
		return d.dialContext(ctx, network, addr)
	}
	// A proxy that answers CONNECT with anything but 200 refused the
	// destination (a rule, a sign-in it wants): named apart from a host that
	// cannot be reached. The tunnel is refused either way.
	t.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return &ProxyRefusedError{Status: resp.StatusCode}
		}
		return nil
	}
	if routes.roots != nil {
		// The CA bundle is trusted on proxied connections only: the TLS to
		// an https proxy and the end-to-end TLS through it.
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if base.TLSClientConfig != nil {
			cfg = base.TLSClientConfig.Clone()
		}
		cfg.RootCAs = routes.roots
		t.TLSClientConfig = cfg
		t.ForceAttemptHTTP2 = true
	}
	return t
}

// decideProxy applies the guard to a destination before any proxy sees it
// and returns the proxy, nil for a direct (guarded) dial, or a refusal.
//
//   - a destination on the reach-directly list, or a loopback name: direct
//     (the guard decides; it refuses loopback);
//   - a dangerous name or a blocked address literal: refused;
//   - a name with any blocked local answer: refused;
//   - a private address or a name with a private local answer (a range the
//     installation opened): direct, so internal services never go out
//     through the proxy;
//   - a name the server cannot resolve: proxied only for a platform-chosen
//     client or a name the class may look up (known services and the
//     administrator's list); otherwise refused.
func decideProxy(req *http.Request, d guardedDialer, opts clientOptions, routes *Routes, p *routeProxy) (*url.URL, error) {
	if m, err := routes.noProxy(req.URL); err != nil || m == nil {
		return nil, nil //nolint:nilerr // a reach-directly match: the guarded direct dial decides
	}
	host := req.URL.Hostname()
	ctx := req.Context()
	if isDangerousHost(host) {
		return nil, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
	}
	blocked := func(ip net.IP) bool { return isIPBlocked(ip, d.privateOK) }
	if d.perRequest && !instancePrivateAllowed(ctx) {
		blocked = isIPBlockedStrict
	}
	if ip := net.ParseIP(host); ip != nil {
		if blocked(ip) {
			return nil, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
		}
		if IsPrivateIP(ip) {
			return nil, nil
		}
		return p.url, nil
	}
	lctx, cancel := context.WithTimeout(ctx, proxyResolveTimeout)
	defer cancel()
	ips, err := resolveSafeIPsWith(lctx, d.resolver, host, blocked)
	if errors.Is(err, ErrUnresolvable) {
		if opts.platform || routes.mayLookup(opts.class, host) {
			return p.url, nil
		}
		return nil, &ProxyLookupError{Host: host}
	}
	if err != nil {
		return nil, fmt.Errorf("ssrf guard: %w", err)
	}
	for _, ip := range ips {
		if IsPrivateIP(ip) {
			return nil, nil
		}
	}
	return p.url, nil
}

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
		case "socks5":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}
