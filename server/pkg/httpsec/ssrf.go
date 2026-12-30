// Package httpsec provides SSRF-safe URL validation and HTTP client
// construction. Any code path that fetches a URL chosen at runtime by
// a tenant (webhook delivery, avatar import, OAuth callback, SCM
// discovery) MUST pipe the URL through ValidateURL before dialing,
// otherwise an attacker who controls that URL can point it at the
// cloud metadata service (169.254.169.254) or internal RFC1918 ranges
// and read back secrets via response echo.
//
// The blocklist is deliberately conservative — prod deployments rarely
// need to POST to 10.x or 172.16.x from the API container, and when
// they do, the right fix is a per-tenant allowlist, not loosening this
// file.
//
// This package is the canonical outbound-request guard; the rules it
// enforces are described in docs/architecture/outbound-requests.md.
package httpsec

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// hardBlockedIPRanges lists CIDRs that MUST NEVER be reachable from
// the API process, regardless of any opt-in env var. Opening these
// yields a security-incident-grade failure:
//
//   - 127.0.0.0/8 / ::1/128: loopback on the API host. A scan here
//     hits the API process itself, which bypasses auth at the
//     transport layer.
//   - 169.254.0.0/16 / fe80::/10: link-local, including AWS/GCP/
//     Azure cloud-metadata (169.254.169.254). A tenant-controlled
//     URL that resolves here leaks IAM credentials.
//   - 100.64.0.0/10: carrier-grade NAT, never a tenant network.
//   - 0.0.0.0/8: "this" network. Not routable.
//   - 224.0.0.0/4 / 240.0.0.0/4 / 255.255.255.255/32: multicast,
//     reserved, broadcast. Never a legitimate outbound target.
var hardBlockedIPRanges = []string{
	"127.0.0.0/8",        // Loopback
	"169.254.0.0/16",     // Link-local (incl. AWS/GCP/Azure IMDS)
	"100.64.0.0/10",      // Carrier-grade NAT
	"0.0.0.0/8",          // "This" network
	"224.0.0.0/4",        // Multicast
	"240.0.0.0/4",        // Reserved
	"255.255.255.255/32", // Broadcast
	"::1/128",            // IPv6 loopback
	"::/128",             // IPv6 unspecified
	"::/96",              // IPv4-compatible IPv6 (deprecated): ::7f00:1 embeds 127.0.0.1
	"fe80::/10",          // IPv6 link-local
	"ff00::/8",           // IPv6 multicast
	"fec0::/10",          // IPv6 site-local (deprecated, still routed internally)
	"fd00:ec2::254/128",  // AWS IMDS over IPv6 (inside fc00::/7)
	"fd20:ce::254/128",   // GCP metadata server over IPv6 (inside fc00::/7)
	// Ranges that embed an IPv4 address the network may translate to: on a
	// NAT64/DNS64 or 6to4 network 64:ff9b::a9fe:a9fe reaches 169.254.169.254.
	"64:ff9b::/96",   // NAT64 well-known prefix
	"64:ff9b:1::/48", // NAT64 local-use prefix
	"2002::/16",      // 6to4
	"2001::/32",      // Teredo
	// IPv4 special-purpose ranges that are never a tenant service.
	"192.0.0.0/24",  // IETF protocol assignments (DS-Lite, NAT64 discovery)
	"198.18.0.0/15", // Benchmarking
}

// hardBlockedReason says why each hardBlockedIPRanges entry is blocked. The
// table above stays a plain string list: server/scripts/security-lint.sh
// (Rule 6) compares it with the shared address-scope definition.
var hardBlockedReason = map[string]HardBlockReason{
	"127.0.0.0/8":        HardBlockLoopback,
	"169.254.0.0/16":     HardBlockLinkLocal,
	"100.64.0.0/10":      HardBlockSharedAddress,
	"0.0.0.0/8":          HardBlockUnspecified,
	"224.0.0.0/4":        HardBlockMulticast,
	"240.0.0.0/4":        HardBlockReserved,
	"255.255.255.255/32": HardBlockBroadcast,
	"::1/128":            HardBlockLoopback,
	"::/128":             HardBlockUnspecified,
	"::/96":              HardBlockEmbeddedIPv4,
	"fe80::/10":          HardBlockLinkLocal,
	"ff00::/8":           HardBlockMulticast,
	"fec0::/10":          HardBlockReserved,
	"fd00:ec2::254/128":  HardBlockMetadata,
	"fd20:ce::254/128":   HardBlockMetadata,
	"64:ff9b::/96":       HardBlockEmbeddedIPv4,
	"64:ff9b:1::/48":     HardBlockEmbeddedIPv4,
	"2002::/16":          HardBlockEmbeddedIPv4,
	"2001::/32":          HardBlockEmbeddedIPv4,
	"192.0.0.0/24":       HardBlockReserved,
	"198.18.0.0/15":      HardBlockReserved,
}

// HardBlockReason says why an address can never be reached, whatever ranges
// the installation opened.
type HardBlockReason string

// Hard-block reasons.
const (
	HardBlockLoopback      HardBlockReason = "loopback"
	HardBlockLinkLocal     HardBlockReason = "link_local"
	HardBlockMetadata      HardBlockReason = "cloud_metadata"
	HardBlockSharedAddress HardBlockReason = "shared_address_space"
	HardBlockUnspecified   HardBlockReason = "unspecified"
	HardBlockMulticast     HardBlockReason = "multicast"
	HardBlockBroadcast     HardBlockReason = "broadcast"
	HardBlockReserved      HardBlockReason = "reserved"
	HardBlockEmbeddedIPv4  HardBlockReason = "embedded_ipv4"
	// HardBlockName: the host name itself is a blocked alias (localhost,
	// the metadata service names).
	HardBlockName HardBlockReason = "blocked_name"
)

// privateIPRanges lists the RFC 1918 / ULA CIDRs. They are blocked by
// default: a tenant-supplied URL must not reach the platform's own network
// (database, Redis, the sensor gateway, other services on the same network).
// An operator opens them in one of two ways (see loadPrivateEgress):
//
//   - OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS: the named private ranges only, in
//     any environment. This is the production setting for an on-prem install
//     whose self-managed GitLab, Jira or SMTP relay sits on a private address;
//     the operator lists that subnet and nothing else.
//   - OPENCTEM_HTTPSEC_ALLOW_PRIVATE=1: every private range, honored only with
//     APP_ENV=development. Anywhere else it would open the platform's own
//     network to every tenant at once, so it is ignored and the API refuses to
//     start (PrivateEgressError).
var privateIPRanges = []string{
	"10.0.0.0/8",     // RFC1918 class A
	"172.16.0.0/12",  // RFC1918 class B
	"192.168.0.0/16", // RFC1918 class C
	"fc00::/7",       // IPv6 ULA
}

// Environment variables read once at start-up. The platform console adds
// ranges at runtime (SetConsolePrivateCIDRs, private_policy.go).
const (
	EnvAllowPrivate      = "OPENCTEM_HTTPSEC_ALLOW_PRIVATE"
	EnvAllowPrivateCIDRs = "OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS"
)

// privateEgressErr is the reason the private-egress settings were refused;
// nothing was opened when it is set.
var privateEgressErr error

// AllowPrivate reports whether every RFC1918 / ULA range is reachable (the
// development-only switch). For start-up logging only; IsIPBlocked decides
// individual calls.
func AllowPrivate() bool { return currentPolicy().all }

// AllowedPrivateCIDRs returns the private ranges opened by
// OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS, for start-up logging.
func AllowedPrivateCIDRs() []string { return netStrings(currentPolicy().env) }

// PrivateEgressError returns why the private-egress settings were refused, or
// nil. The server refuses to start on it; the guard already ignores a refused
// setting, so a binary that does not check it still keeps every private range
// blocked.
func PrivateEgressError() error { return privateEgressErr }

// ValidatePrivateEgress checks the private-egress settings for appEnv
// (APP_ENV) without applying them. Config validation calls it so the server
// refuses to start on a setting the guard would ignore.
func ValidatePrivateEgress(appEnv, allowAll, cidrs string) error {
	_, _, err := loadPrivateEgress(appEnv, allowAll, cidrs)
	return err
}

// loadPrivateEgress parses the private-egress settings. On any error nothing
// is opened (fail closed).
func loadPrivateEgress(appEnv, allowAll, cidrs string) (bool, []*net.IPNet, error) {
	var all bool
	switch strings.TrimSpace(allowAll) {
	case "", "0":
	case "1":
		if appEnv != "development" {
			return false, nil, fmt.Errorf("%s=1 opens every private network range to every tenant and is honored only with APP_ENV=development (APP_ENV=%q); list the ranges the API must reach in %s instead", EnvAllowPrivate, appEnv, EnvAllowPrivateCIDRs)
		}
		all = true
	default:
		return false, nil, fmt.Errorf("%s must be empty or \"1\", got %q", EnvAllowPrivate, allowAll)
	}

	nets := make([]*net.IPNet, 0, strings.Count(cidrs, ",")+1)
	for _, raw := range strings.Split(cidrs, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			return false, nil, fmt.Errorf("%s: %q is not a CIDR", EnvAllowPrivateCIDRs, raw)
		}
		if !insidePrivateRange(n) {
			return false, nil, fmt.Errorf("%s: %s is not inside a private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7)", EnvAllowPrivateCIDRs, n)
		}
		nets = append(nets, n)
	}
	return all, nets, nil
}

// insidePrivateRange reports whether n lies wholly inside one private range.
func insidePrivateRange(n *net.IPNet) bool {
	ones, bits := n.Mask.Size()
	for _, p := range privateCIDRs {
		pOnes, pBits := p.Mask.Size()
		if bits == pBits && ones >= pOnes && p.Contains(n.IP) {
			return true
		}
	}
	return false
}

// dangerousHosts is a string-level allowlist rejection for common
// aliases that hit metadata/local services before DNS resolves.
// These stay blocked whatever private ranges are open — "localhost" and
// the IMDS aliases are never legitimate outbound targets.
var dangerousHosts = []string{
	"localhost",
	"metadata",
	"metadata.google.internal",
	"metadata.google",
	"169.254.169.254",
}

// guardedDialer is the SSRF-guarded dial: resolve once with resolver, vet
// every answer, connect to the vetted IPs with dial. Production uses
// defaultDialer; tests build their own value (a scripted DNS server, a
// recording dial) instead of mutating package state.
type guardedDialer struct {
	resolver ipResolver
	// privateOK lets this dialer reach RFC1918 / ULA addresses. Hard-blocked
	// ranges (loopback, link-local and cloud metadata, CGNAT, ...) stay
	// blocked. Only PrivateAllowedHTTPClient sets it.
	privateOK bool
	// perRequest makes the private-range decision per connection from the
	// dial context (see RequestPolicyHTTPClient).
	perRequest bool
	// publicOnly refuses every private address, whatever the installation or
	// the request opens (see PublicOnlyHTTPClient).
	publicOnly bool
	// dial connects to an already-vetted IP literal; it never resolves.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ipResolver is the lookup the guard uses (*net.Resolver; a fake in tests).
type ipResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// dialAttemptTimeout bounds one connection attempt while other vetted
// addresses remain to be tried. A network that drops packets to one address
// family (no IPv6 route, a firewall that silently discards) must not spend
// the whole request budget on the first address; the last address gets the
// dialer's own timeout.
const dialAttemptTimeout = 4 * time.Second

var defaultDialer = guardedDialer{
	resolver: net.DefaultResolver,
	dial:     (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
}

var hardBlockedCIDRs []*net.IPNet
var hardBlockedReasons []HardBlockReason
var privateCIDRs []*net.IPNet

func init() {
	for _, cidr := range hardBlockedIPRanges {
		if _, ipNet, err := net.ParseCIDR(cidr); err == nil {
			hardBlockedCIDRs = append(hardBlockedCIDRs, ipNet)
			hardBlockedReasons = append(hardBlockedReasons, hardBlockedReason[cidr])
		}
	}
	for _, cidr := range privateIPRanges {
		if _, ipNet, err := net.ParseCIDR(cidr); err == nil {
			privateCIDRs = append(privateCIDRs, ipNet)
		}
	}
	appEnv := os.Getenv("APP_ENV")
	if appEnv == "" {
		appEnv = "production" // the internal/config default
	}
	var all bool
	var env []*net.IPNet
	all, env, privateEgressErr = loadPrivateEgress(
		appEnv, os.Getenv(EnvAllowPrivate), os.Getenv(EnvAllowPrivateCIDRs))
	policy.Store(&egressPolicy{all: all, env: env})
}

// IsIPBlocked reports whether the given IP is not reachable under
// the current policy. Hard-blocked CIDRs always return true; a private
// (RFC1918 / ULA) address is reachable only when the development switch is on or it is
// inside a range the operator opened.
func IsIPBlocked(ip net.IP) bool {
	return isIPBlocked(ip, false)
}

// IsPrivateIP reports whether ip is in an RFC1918 or ULA range: reachable
// only where the installation opened it, and a private destination for
// features that are allowed per organization.
func IsPrivateIP(ip net.IP) bool {
	for _, cidr := range privateCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// isIPBlocked is IsIPBlocked with a per-call private switch: when
// privateOK is true every RFC1918 / ULA address is reachable (the
// hard-blocked ranges and the platform's own service addresses never are).
func isIPBlocked(ip net.IP, privateOK bool) bool {
	if _, hard := hardBlockReason(ip); hard {
		return true
	}
	if privateOK {
		return false
	}
	// One snapshot per check: a console change mid-check cannot mix two
	// policies.
	p := currentPolicy()
	if p.all {
		return false
	}
	if p.opens(ip) != nil {
		return false
	}
	return IsPrivateIP(ip)
}

// hardBlockReason returns why ip can never be reached, if it cannot: a
// hard-blocked range, or one of the platform's own service addresses
// (platform_services.go), which no opened range or private switch unlocks.
func hardBlockReason(ip net.IP) (HardBlockReason, bool) {
	for i, cidr := range hardBlockedCIDRs {
		if cidr.Contains(ip) {
			return hardBlockedReasons[i], true
		}
	}
	if isPlatformService(ip) {
		return HardBlockPlatformService, true
	}
	return "", false
}

// ValidateHost resolves host (a bare hostname or host:port) and rejects it if
// any resolved A/AAAA record falls in a blocked CIDR, under the same policy as
// the HTTP SSRF guard. For non-HTTP outbound targets such as SMTP relays.
// Fail-closed on DNS resolution failure. Internal targets (RFC1918) are only
// permitted when the operator sets the allow-private flag (same as webhooks).
func ValidateHost(ctx context.Context, host string) error {
	_, err := ResolveSafeHost(ctx, host)
	return err
}

// ResolveSafeHost validates host (a bare hostname or host:port) exactly like
// ValidateHost — every resolved A/AAAA record must be out of the blocked
// ranges under the current policy — and additionally returns one safe resolved
// IP. Callers that dial a non-HTTP target (e.g. SMTP) should dial this pinned
// IP rather than re-resolve the hostname at dial time; re-resolving reopens a
// DNS-rebinding TOCTOU window where the second lookup returns an internal IP.
// Fail-closed on DNS resolution failure.
func ResolveSafeHost(ctx context.Context, host string) (net.IP, error) {
	ips, err := resolveSafeIPs(ctx, net.DefaultResolver, host)
	if err != nil {
		return nil, err
	}
	return ips[0], nil
}

// resolveSafeIPs is ResolveSafeHost returning every vetted address, in
// resolver order, so a dialer can fall back across them without resolving
// again.
func resolveSafeIPs(ctx context.Context, resolver ipResolver, host string) ([]net.IP, error) {
	return resolveSafeIPsPolicy(ctx, resolver, host, false)
}

// resolveSafeIPsPolicy is resolveSafeIPs with the per-call private switch of
// isIPBlocked.
func resolveSafeIPsPolicy(ctx context.Context, resolver ipResolver, host string, privateOK bool) ([]net.IP, error) {
	return resolveSafeIPsWith(ctx, resolver, host, func(ip net.IP) bool { return isIPBlocked(ip, privateOK) })
}

// isIPBlockedStrict blocks every private range as well as the hard-blocked
// ones, whatever ranges the installation opened.
func isIPBlockedStrict(ip net.IP) bool {
	if _, hard := hardBlockReason(ip); hard {
		return true
	}
	return IsPrivateIP(ip)
}

// ErrBlockedDestination is the guard's refusal of a destination: the host is
// a blocked alias, or one of its addresses is in a blocked range. The error
// never names the resolved address: a caller-chosen host name that resolves
// into the platform's own network would otherwise tell the caller which
// internal names exist and where they point. Test with errors.Is.
var ErrBlockedDestination = errors.New("host resolves to a blocked address")

// ErrUnresolvable is the guard's answer for a host that has no usable
// address. The resolver's own error is kept for errors.As (a *net.DNSError)
// but not printed: its text names the platform's resolver.
var ErrUnresolvable = errors.New("host does not resolve")

// unresolvableError carries the resolver's error without printing it.
type unresolvableError struct{ cause error }

func (e *unresolvableError) Error() string { return ErrUnresolvable.Error() }

func (e *unresolvableError) Unwrap() []error {
	if e.cause == nil {
		return []error{ErrUnresolvable}
	}
	return []error{ErrUnresolvable, e.cause}
}

func newUnresolvable(cause error) error { return &unresolvableError{cause: cause} }

// isDangerousHost reports a blocked alias, in any letter case and with or
// without the trailing dot of a fully qualified name.
func isDangerousHost(host string) bool {
	return slices.Contains(dangerousHosts, strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."))
}

// resolveSafeIPsWith resolves host once and vets every answer with blocked.
func resolveSafeIPsWith(ctx context.Context, resolver ipResolver, host string, blocked func(net.IP) bool) ([]net.IP, error) {
	if host == "" {
		return nil, fmt.Errorf("empty host")
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if isDangerousHost(host) {
		return nil, ErrBlockedDestination
	}
	if ip := net.ParseIP(host); ip != nil {
		if blocked(ip) {
			return nil, ErrBlockedDestination
		}
		return []net.IP{ip}, nil
	}
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, newUnresolvable(err)
	}
	safe := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if blocked(ip.IP) {
			return nil, ErrBlockedDestination
		}
		safe = append(safe, ip.IP)
	}
	if len(safe) == 0 {
		return nil, newUnresolvable(nil)
	}
	return safe, nil
}

// ValidationResult carries the parsed URL + the DNS-pinned IP set so
// callers that want to prevent DNS rebinding can dial one of the
// resolved IPs rather than re-resolve at dial time.
type ValidationResult struct {
	URL         *url.URL
	ResolvedIPs []net.IP
}

// ValidateURL parses rawURL, confirms scheme is http/https, blocks
// common dangerous hostnames, resolves DNS and rejects if any A/AAAA
// hits a blocked CIDR. Returns the parsed URL + pinned IPs. On any
// failure, returns an error — callers MUST NOT proceed to dial.
//
// Fail-closed on DNS lookup failure: if we cannot resolve, we cannot
// verify the target is safe, so the request is rejected.
func ValidateURL(rawURL string) (*ValidationResult, error) {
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
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme: %s (only http/https allowed)", parsed.Scheme)
	}

	if parsed.Hostname() == "" {
		return nil, fmt.Errorf("URL has no host")
	}

	lookupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	validIPs, err := resolveSafeIPs(lookupCtx, net.DefaultResolver, parsed.Hostname())
	if err != nil {
		return nil, err
	}
	return &ValidationResult{URL: parsed, ResolvedIPs: validIPs}, nil
}

// SafeHTTPClient returns an *http.Client whose dialer rejects any
// connection attempt to a blocked CIDR at the transport layer. This
// is the belt to ValidateURL's braces: even if a caller forgets to
// validate up front, the dial will fail closed. Use this as the
// default http.Client for tenant-facing outbound HTTP.
//
// The dialer resolves the host ONCE, vets every answer, and then dials the
// vetted IP itself. It must never hand the hostname to net.Dialer: that
// resolves it a second time, and a DNS-rebinding attacker answers the second
// query with an internal address (TTL 0) after the first one passed the
// check. Only the TCP connection is pinned — the transport still uses the
// request's hostname for the Host header and for TLS SNI and certificate
// verification, so HTTPS keeps working unchanged.
//
// Callers should still ValidateURL themselves because the dialer-only
// check happens AFTER DNS resolution, so a request to a
// tenant-supplied URL will have burned a DNS lookup and possibly
// emitted it to a DNS server the attacker controls. ValidateURL
// rejects before the lookup leaves the host process.
func SafeHTTPClient(timeout time.Duration, opts ...ClientOption) *http.Client {
	return newSafeHTTPClient(timeout, defaultDialer, opts...)
}

// PrivateAllowedHTTPClient is SafeHTTPClient for a destination an operator
// explicitly allowed to be on a private network (a self-hosted model server).
// RFC1918 and ULA addresses are reachable; loopback, link-local and cloud
// metadata, CGNAT, the other hard-blocked ranges and the platform's own
// service addresses (SetPlatformServiceAddrs) still are not, and the
// resolve-once, dial-the-vetted-IP rule against DNS rebinding is unchanged.
// Use it only for a URL set by a platform administrator, never one an
// organization supplies.
func PrivateAllowedHTTPClient(timeout time.Duration, opts ...ClientOption) *http.Client {
	d := defaultDialer
	d.privateOK = true
	return newSafeHTTPClient(timeout, d, opts...)
}

// ValidateHostAllowPrivate is ValidateHost for a destination an operator
// allowed on a private network (see PrivateAllowedHTTPClient).
func ValidateHostAllowPrivate(ctx context.Context, host string) error {
	_, err := resolveSafeIPsPolicy(ctx, net.DefaultResolver, host, true)
	return err
}

type instancePrivateKey struct{}

// WithInstancePrivate marks ctx so a RequestPolicyHTTPClient connection made
// for it may reach the private ranges this installation opened (the
// allow-list), as SafeHTTPClient does. Without the mark every private range
// is refused.
func WithInstancePrivate(ctx context.Context) context.Context {
	return context.WithValue(ctx, instancePrivateKey{}, true)
}

func instancePrivateAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(instancePrivateKey{}).(bool)
	return v
}

// RequestPolicyHTTPClient is SafeHTTPClient with the private-range decision
// made per connection, at dial time, from the request's context: a context
// marked with WithInstancePrivate may reach the installation's allowed
// private ranges; any other context reaches public addresses only, even
// where the installation allows private ranges. The decision is taken on the
// same single resolution the dial uses, so DNS rebinding cannot change it.
// Keep-alives are off, so a connection opened under one policy is never
// reused for a request under another.
func RequestPolicyHTTPClient(timeout time.Duration, opts ...ClientOption) *http.Client {
	return RequestPolicyHTTPClientWithResolver(timeout, net.DefaultResolver, opts...)
}

// Resolver is the name lookup the guarded dialer uses (*net.Resolver).
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// RequestPolicyHTTPClientWithResolver is RequestPolicyHTTPClient with its
// own resolver (a scripted one in tests of a caller's policy). The guard and
// the per-connection private-range decision are the same.
func RequestPolicyHTTPClientWithResolver(timeout time.Duration, r Resolver, opts ...ClientOption) *http.Client {
	d := defaultDialer
	d.resolver = r
	d.perRequest = true
	tr := newGuardedTransport(d)
	tr.DisableKeepAlives = true
	return wrapClient(timeout, tr, d, opts)
}

// SafeHTTPClientWithHeaderTimeout is SafeHTTPClient for upstreams that take
// longer than the default 15 s to start answering (crt.sh builds a large JSON
// answer before sending headers). Same SSRF guard; only the wait for response
// headers differs. A non-positive responseHeaderTimeout keeps the default.
func SafeHTTPClientWithHeaderTimeout(timeout, responseHeaderTimeout time.Duration, opts ...ClientOption) *http.Client {
	tr := newGuardedTransport(defaultDialer)
	if responseHeaderTimeout > 0 {
		tr.ResponseHeaderTimeout = responseHeaderTimeout
	}
	return wrapClient(timeout, tr, defaultDialer, opts)
}

func newSafeHTTPClient(timeout time.Duration, d guardedDialer, opts ...ClientOption) *http.Client {
	return wrapClient(timeout, newGuardedTransport(d), d, opts)
}

// headerWait is how long a client waits for the response headers (a variable for
// tests).
var headerWait = 15 * time.Second

// newGuardedTransport is the direct, guarded transport of a client.
func newGuardedTransport(d guardedDialer) *http.Transport {
	tr := &http.Transport{
		DialContext:           d.dialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: headerWait,
		IdleConnTimeout:       30 * time.Second,
	}
	registerGuardedTransport(tr)
	return tr
}

// wrapClient builds the client around the routed transport (egress
// routes, egress_transport.go) of tr.
func wrapClient(timeout time.Duration, tr *http.Transport, d guardedDialer, opts []ClientOption) *http.Client {
	o := resolveOptions(opts)
	if o.class == ClassAI && timeout > 0 {
		// A model sends its headers when the whole answer is there.
		tr.ResponseHeaderTimeout = timeout
	}
	if o.trust != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: o.trust, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     newRoutedTransport(tr, d, o),
		CheckRedirect: CheckRedirect,
	}
}

// maxRedirects bounds a redirect chain of a guarded client.
const maxRedirects = 5

// CheckRedirect is the default redirect policy of every guarded client. Each
// hop is dialed through the guard again, so a redirect cannot reach a blocked
// address; this policy also refuses a hop from https to http, which would
// send the request (and any credential the transport keeps for the same
// host) in clear text, and bounds the chain. A client that must not follow
// redirects at all replaces it. A caller that installs its own callback calls
// CheckRedirect first so it keeps both rules.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("stopped after too many redirects")
	}
	if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return errors.New("redirect from https to http refused")
	}
	return nil
}

// SafeDialContext is the SSRF-guarded dial function behind SafeHTTPClient,
// exported for transports that need their own http.Transport settings (an
// SDK client, a custom TLS config). It resolves addr's host once, refuses it
// if any answer is in a blocked range, and connects to the vetted addresses
// only — every one of them, the two families interleaved, each attempt
// bounded while others remain — so a second DNS answer can never redirect the
// connection and a host without an IPv6 route still reaches IPv4.
func SafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return defaultDialer.dialContext(ctx, network, addr)
}

func (d guardedDialer) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if d.publicOnly || (d.perRequest && !instancePrivateAllowed(ctx)) {
		ips, err = resolveSafeIPsWith(ctx, d.resolver, host, isIPBlockedStrict)
	} else {
		ips, err = resolveSafeIPsPolicy(ctx, d.resolver, host, d.privateOK)
	}
	if err != nil {
		return nil, fmt.Errorf("ssrf guard: %w", err)
	}
	ips = interleaveFamilies(ips)
	errs := make([]error, 0, len(ips))
	for i, ip := range ips {
		attemptCtx, cancel := ctx, context.CancelFunc(func() {})
		if i < len(ips)-1 {
			attemptCtx, cancel = context.WithTimeout(ctx, dialAttemptTimeout)
		}
		conn, dialErr := d.dial(attemptCtx, network, net.JoinHostPort(ip.String(), port))
		cancel()
		if dialErr == nil {
			return conn, nil
		}
		errs = append(errs, dialErr)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, newDialError(errs)
}

// interleaveFamilies orders the vetted addresses so the two families
// alternate, starting with the family of the resolver's first answer (the
// address ordering of RFC 8305, section 4). With every IPv6 address first, a
// host without an IPv6 route would fail all of them before it tried IPv4.
func interleaveFamilies(ips []net.IP) []net.IP {
	if len(ips) < 2 {
		return ips
	}
	first := ips[0].To4() != nil
	var same, other []net.IP
	for _, ip := range ips {
		if (ip.To4() != nil) == first {
			same = append(same, ip)
		} else {
			other = append(other, ip)
		}
	}
	out := make([]net.IP, 0, len(ips))
	for i := 0; i < len(same) || i < len(other); i++ {
		if i < len(same) {
			out = append(out, same[i])
		}
		if i < len(other) {
			out = append(out, other[i])
		}
	}
	return out
}

// dialError is the failure of every attempt of one dial. Its text names each
// address and why it failed, so a log says "IPv4 timed out, IPv6 has no
// route" instead of only the last attempt; errors.Is and errors.As see every
// cause (a timeout stays a net.Error).
type dialError struct{ errs []error }

func newDialError(errs []error) error {
	switch len(errs) {
	case 0:
		return errors.New("ssrf guard: no address to dial")
	case 1:
		return errs[0]
	}
	return &dialError{errs: errs}
}

func (e *dialError) Error() string {
	parts := make([]string, len(e.errs))
	for i, err := range e.errs {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; ")
}

func (e *dialError) Unwrap() []error { return e.errs }
