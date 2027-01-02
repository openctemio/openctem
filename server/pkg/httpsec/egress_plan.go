package httpsec

// One decision for the save check and the real request: where a destination
// goes, and whether it may be reached at all. The routed transport asks when
// it dials; CheckDestination asks before anything is stored or sent.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// destinationPlan is where one destination goes: directly (through the
// guard), or through the proxy to target.
type destinationPlan struct {
	direct bool
	// target is the host:port the proxy is asked to connect to: the address
	// the guard checked, or the name when byName.
	target string
	// byName: the server cannot resolve the name, so the proxy is asked to.
	byName bool
	// ips are the checked addresses, when the plan looked the host up.
	ips []net.IP
}

// planDestination applies the guard to a destination before any proxy sees
// it.
//
//   - a class without a proxy, a destination on the reach-directly list, or a
//     loopback name: direct (the direct dial decides);
//   - a dangerous name or a blocked address literal: refused;
//   - a name with any blocked local answer: refused;
//   - a private address or a name with a private local answer (a range the
//     installation opened): direct, so internal services never go out
//     through the proxy;
//   - a name with public local answers: through the proxy to the first
//     checked address (pinned), never to the name, so the proxy cannot
//     resolve it again to another address (rebinding, split-horizon DNS);
//   - a name the server cannot resolve: through the proxy by name for a
//     platform-chosen client; for an organization-chosen address only over
//     https and for a name the class may look up (known services and the
//     administrator's list); otherwise refused.
func planDestination(ctx context.Context, scheme, host, port string, d guardedDialer, opts clientOptions, routes *Routes) (destinationPlan, error) {
	direct := destinationPlan{direct: true}
	if routes.routeFor(opts.class) == nil {
		return direct, nil
	}
	addr := net.JoinHostPort(host, port)
	if m, err := routes.noProxy(&url.URL{Scheme: schemeHTTPS, Host: addr}); err != nil || m == nil {
		return direct, nil //nolint:nilerr // a reach-directly match: the guarded direct dial decides
	}
	if isDangerousHost(host) {
		return destinationPlan{}, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
	}
	blocked := d.blockedFor(ctx)
	if ip := net.ParseIP(host); ip != nil {
		if blocked(ip) {
			return destinationPlan{}, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
		}
		if IsPrivateIP(ip) {
			return direct, nil
		}
		return destinationPlan{target: net.JoinHostPort(ip.String(), port), ips: []net.IP{ip}}, nil
	}
	lctx, cancel := context.WithTimeout(ctx, proxyResolveTimeout)
	defer cancel()
	ips, err := resolveSafeIPsWith(lctx, d.resolver, host, blocked)
	if errors.Is(err, ErrUnresolvable) {
		return planByName(scheme, host, addr, d, opts, routes)
	}
	if err != nil {
		return destinationPlan{}, fmt.Errorf("ssrf guard: %w", err)
	}
	for _, ip := range ips {
		if IsPrivateIP(ip) {
			return direct, nil
		}
	}
	return destinationPlan{target: net.JoinHostPort(ips[0].String(), port), ips: ips}, nil
}

// planByName decides for a name the server cannot resolve.
func planByName(scheme, host, addr string, d guardedDialer, opts clientOptions, routes *Routes) (destinationPlan, error) {
	byName := destinationPlan{target: addr, byName: true}
	if opts.platform && !d.publicOnly {
		return byName, nil
	}
	if looksLikeAddress(host) {
		return destinationPlan{}, fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
	}
	if d.publicOnly {
		routes = nil // the built-in services only, not the operator's list
	}
	if scheme == schemeHTTPS && routes.mayLookup(opts.class, host) {
		return byName, nil
	}
	return destinationPlan{}, &ProxyLookupError{Host: host}
}

// blockedFor is the address rule of a connection made by d for ctx.
func (d guardedDialer) blockedFor(ctx context.Context) func(net.IP) bool {
	if d.publicOnly || (d.perRequest && !instancePrivateAllowed(ctx)) {
		return isIPBlockedStrict
	}
	return func(ip net.IP) bool { return isIPBlocked(ip, d.privateOK) }
}

// PrivateAllowedDestination checks as a PrivateAllowedHTTPClient connects.
// Like it, only for an address a platform administrator set.
func PrivateAllowedDestination() ClientOption {
	return func(o *clientOptions) { o.privateOK = true }
}

// PerRequestDestination checks as a RequestPolicyHTTPClient connects: the
// context passed to the check decides about private ranges
// (WithInstancePrivate).
func PerRequestDestination() ClientOption {
	return func(o *clientOptions) { o.perRequest = true }
}

// checkTimeout bounds a destination check.
const checkTimeout = 10 * time.Second

// CheckDestination answers, before anything is stored or sent, what a
// guarded client built with the same options would decide now for rawURL.
// A refusal wraps ErrBlockedDestination or ErrUnresolvable. The client checks
// again when it connects.
func CheckDestination(ctx context.Context, rawURL string, opts ...ClientOption) (*ValidationResult, error) {
	return checkDestination(ctx, rawURL, defaultDialer, opts...)
}

func checkDestination(ctx context.Context, rawURL string, d guardedDialer, opts ...ClientOption) (*ValidationResult, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// url.Parse wraps its error in *url.Error, whose text repeats the whole
		// input. The input is often a credential (a Slack or Teams webhook URL,
		// a URL with a token in its query), and this error reaches status
		// fields and logs, so keep only the reason.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != schemeHTTP && scheme != schemeHTTPS {
		return nil, fmt.Errorf("unsupported scheme: %s (only http/https allowed)", parsed.Scheme)
	}
	host := parsed.Hostname()
	if host == "" {
		return nil, fmt.Errorf("URL has no host")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
		if scheme == "http" {
			port = "80"
		}
	}
	o := resolveOptions(opts)
	d.privateOK = d.privateOK || o.privateOK
	d.perRequest = d.perRequest || o.perRequest
	routes := CurrentRoutes()
	if o.fixed {
		routes = o.routes
	}

	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	plan, err := planDestination(ctx, scheme, host, port, d, o, routes)
	if err != nil {
		return nil, err
	}
	if plan.direct {
		if plan.ips, err = resolveSafeIPsWith(ctx, d.resolver, host, d.blockedFor(ctx)); err != nil {
			return nil, err
		}
	}
	return &ValidationResult{URL: parsed, ResolvedIPs: plan.ips, ByName: plan.byName}, nil
}

// s3HostPattern matches the host names only Amazon S3 creates. Other names
// under amazonaws.com can be created by any of the cloud's customers, with
// addresses of their choosing.
var s3HostPattern = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9.-]*\.)?s3(?:(?:\.dualstack)?\.[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]\.amazonaws\.com(?:\.cn)?|\.amazonaws\.com)$`)

// s3HostShapes is s3HostPattern as the console lists it.
var s3HostShapes = []string{"s3.amazonaws.com", "s3.<region>.amazonaws.com", "<bucket>.s3.<region>.amazonaws.com",
	"<bucket>.s3.dualstack.<region>.amazonaws.com"}
