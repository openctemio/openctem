package httpsec

// Outbound routes: how the platform's own outbound HTTP(S) requests leave the
// server, directly or through an operator proxy, per destination class.
// Design and threat model: docs/architecture/outbound-requests.md, "Outbound
// proxy".
//
// Every client this package builds carries a destination class (ForClass,
// default ClassOther). Its transport reads the routes in force on every
// request (an atomic snapshot), so a console change applies without a
// restart. Before any request goes to a proxy the guard still judges the
// destination (egress_transport.go): the proxy never becomes a way into a
// range the direct dial would refuse.

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"golang.org/x/net/http/httpproxy"
)

// Class is the destination class of an outbound client: the unit a route is
// chosen for.
type Class string

// Destination classes.
const (
	// ClassSourceControl: code hosts (GitHub, GitLab, Bitbucket, Azure
	// DevOps) and git rule sources.
	ClassSourceControl Class = "source_control"
	// ClassAI: AI providers, the platform's and organizations' own.
	ClassAI Class = "ai"
	// ClassTicketing: ticketing systems (Jira).
	ClassTicketing Class = "ticketing"
	// ClassImports: scanner and import APIs (DefectDojo, bug bounty
	// platforms).
	ClassImports Class = "imports"
	// ClassNotifications: webhooks and chat (Slack, Teams, Telegram, generic
	// webhooks, Splunk HEC, the platform alert webhook).
	ClassNotifications Class = "notifications"
	// ClassIdentity: sign-in providers (OIDC, social sign-in, SAML metadata,
	// CI identity tokens, CAPTCHA verification, MCP client metadata).
	ClassIdentity Class = "identity"
	// ClassPublicData: the platform's own feeds and updates (vulnerability
	// feed, release feed, program feed, content packs, public lookups).
	ClassPublicData Class = "public_data"
	// ClassOther: anything else (organization file storage, untagged
	// clients).
	ClassOther Class = "other"
	// ClassOrganizationIdentity: a sign-in provider whose address an
	// organization entered (PublicOnlyHTTPClient). It has no route setting: it
	// takes the one of ClassIdentity. Its outcomes count apart, so that an
	// address somebody mistyped does not look like the platform's providers
	// failing.
	ClassOrganizationIdentity Class = "organization_identity"
)

// routed is the class whose route and known services c uses.
func (c Class) routed() Class {
	if c == ClassOrganizationIdentity {
		return ClassIdentity
	}
	return c
}

var allClasses = []Class{ClassSourceControl, ClassAI, ClassTicketing, ClassImports,
	ClassNotifications, ClassIdentity, ClassPublicData, ClassOther}

// Classes lists every destination class with a route setting, in display order.
func Classes() []Class { return slices.Clone(allClasses) }

// Valid reports a class with a route setting.
func (c Class) Valid() bool { return slices.Contains(allClasses, c) }

// ClientOption adjusts a client built by this package.
type ClientOption func(*clientOptions)

type clientOptions struct {
	class    Class
	platform bool
	// privateOK and perRequest are the dialer rule of a destination check
	// (PrivateAllowedDestination, PerRequestDestination).
	privateOK  bool
	perRequest bool
	// routes, when set, replaces the routes in force (a test of unsaved
	// settings).
	routes *Routes
	// fixed: routes is set, even to nil (every class direct).
	fixed bool
	// trust, when set, is all this client trusts for the destination.
	trust *x509.CertPool
}

// TrustOnly makes the client accept a destination only when its certificate
// leads to an authority in pool, directly and through a proxy alike. For one
// connection whose administrator gave its own authority; nothing else changes.
func TrustOnly(pool *x509.CertPool) ClientOption {
	return func(o *clientOptions) { o.trust = pool }
}

// ForClass sets the destination class the client's route is chosen for.
func ForClass(c Class) ClientOption {
	return func(o *clientOptions) {
		if c.Valid() {
			o.class = c
		}
	}
}

// PlatformChosen marks a client whose destinations are fixed in code or set
// by the platform operator or administrator, never by an organization or a
// client. A name the server cannot resolve may then be left to the proxy to
// resolve. Without the mark it may only if it is a known service of the
// class or on the administrator's lookup list.
func PlatformChosen() ClientOption {
	return func(o *clientOptions) { o.platform = true }
}

// UsingRoutes makes the client use r instead of the routes in force (nil:
// every class direct). For a connection test of settings not saved yet.
func UsingRoutes(r *Routes) ClientOption {
	return func(o *clientOptions) { o.routes, o.fixed = r, true }
}

func resolveOptions(opts []ClientOption) clientOptions {
	o := clientOptions{class: ClassOther}
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	return o
}

// Route values of RouteSettings.Routes.
const (
	// RouteDefault follows RouteSettings.Default.
	RouteDefault = "default"
	// RouteDirect connects directly (through the guard).
	RouteDirect = "direct"
)

// Limits of the route settings.
const (
	MaxRouteProxies     = 4
	MaxRouteListEntries = 100
	MaxCABundleBytes    = 64 << 10
	MaxCABundleCerts    = 20
)

// RouteProxy is one proxy of the route settings.
type RouteProxy struct {
	// ID names the proxy in routes ("main", "ai").
	ID string
	// URL is scheme://host[:port]; scheme http, https or socks5. No
	// credentials, path, query or fragment.
	URL string
	// Username and Password are the optional Basic (or SOCKS5) sign-in.
	Username string
	Password string //nolint:gosec // G117: held only in memory for the proxied transport
}

// RouteSettings is the input of CompileRoutes.
type RouteSettings struct {
	Proxies []RouteProxy
	// Default is the ID of the proxy classes follow by default; "" or
	// RouteDirect: direct.
	Default string
	// Routes overrides a class: RouteDefault, RouteDirect or a proxy ID.
	Routes map[Class]string
	// NoProxy are destinations always reached directly: a host name, a
	// .suffix (or *.suffix), an IP address or a CIDR range.
	NoProxy []string
	// ProxyLookup are extra names an organization-chosen destination may use
	// when the server cannot resolve them (the proxy resolves them): a host
	// name or a *.suffix.
	ProxyLookup []string
	// CABundle is PEM: certificates trusted, beside the system roots, on
	// proxied connections only (a TLS-inspecting proxy).
	CABundle []byte
	// Source names where the settings come from ("console", "environment").
	Source string

	// Held are the IDs of proxies whose traffic is held: never sent, and
	// never sent another way.
	Held []string

	// noProxyRead marks a list read from the standard NO_PROXY.
	noProxyRead bool
}

// Route sources.
const (
	RouteSourceNone        = "none"
	RouteSourceEnvironment = "environment"
	RouteSourceConsole     = "console"
)

// Routes is a compiled, immutable route table.
type Routes struct {
	gen      uint64
	source   string
	proxies  map[string]*routeProxy
	order    []string
	routes   map[Class]*routeProxy
	noProxy  func(*url.URL) (*url.URL, error)
	lookup   []string
	roots    *x509.CertPool
	caCerts  []CACertInfo
	secrets  []string
	settings RouteSettings
}

type routeProxy struct {
	id      string
	url     *url.URL // with credentials
	addr    string   // host:port the transport dials
	display string   // scheme://host:port, no credentials
	held    bool     // see RouteSettings.Held
	// byNameUntil (Unix seconds): the proxy refused an address and accepted
	// the name; until then it is asked by name. Kept with the route table, so
	// a change of the routes forgets it.
	byNameUntil atomic.Int64
}

// CACertInfo describes one certificate of the bundle (audit, console).
type CACertInfo struct {
	Subject  string `json:"subject"`
	NotAfter string `json:"not_after"`
	SHA256   string `json:"sha256"`
}

// RouteView is a class's route as the console shows it.
type RouteView struct {
	Class Class
	// ProxyID is "" for direct.
	ProxyID string
	// Proxy is scheme://host:port of the proxy, "" for direct.
	Proxy string
}

var routeGen atomic.Uint64

var currentRoutesPtr atomic.Pointer[Routes]

// envRoutes are the routes of the server environment (nil: none).
var envRoutes *Routes

var proxyIDPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// Environment variables of the bootstrap routes.
const (
	EnvEgressProxy   = "OPENCTEM_EGRESS_PROXY"
	EnvEgressNoProxy = "OPENCTEM_EGRESS_NO_PROXY"
)

func init() {
	r, warnings, err := EnvRoutesFrom(os.Getenv)
	if err == nil {
		envRoutes, envWarnings = r, warnings
	}
	// A refused env value routes nothing (fail closed to direct, guarded
	// dials); config validation refuses to start on it (ValidateEnvRoutes).
	currentRoutesPtr.Store(envRoutes)
}

// EnvRoutesFrom builds the bootstrap routes from the environment:
// OPENCTEM_EGRESS_PROXY (else HTTPS_PROXY / https_proxy) for every class,
// with OPENCTEM_EGRESS_NO_PROXY (else NO_PROXY / no_proxy); the legacy
// OPENCTEM_HTTPSEC_FEED_PROXY routes the public data class when set. nil when
// nothing is set.
//
// The product's own variables are read strictly. The standard variables are
// read as other tools read them: HTTPS_PROXY may leave out http://, and an
// entry of NO_PROXY that is not understood is skipped and reported in the
// warnings.
func EnvRoutesFrom(getenv func(string) string) (*Routes, []EnvWarning, error) {
	first := func(keys ...string) (string, string) {
		for _, k := range keys {
			if v := strings.TrimSpace(getenv(k)); v != "" {
				return k, v
			}
		}
		return "", ""
	}
	mainKey, mainURL := first(EnvEgressProxy, "HTTPS_PROXY", "https_proxy")
	noProxyKey, noProxy := first(EnvEgressNoProxy, "NO_PROXY", "no_proxy")
	feedURL := strings.TrimSpace(getenv(EnvFeedProxy))
	feedNoProxy := strings.TrimSpace(getenv(EnvFeedNoProxy))
	if mainURL == "" && feedURL == "" {
		return nil, nil, nil
	}
	s := RouteSettings{Source: RouteSourceEnvironment, Routes: map[Class]string{}}
	var warnings []EnvWarning
	if mainURL != "" {
		if mainKey != EnvEgressProxy && !strings.Contains(mainURL, "://") {
			mainURL = "http://" + mainURL
		}
		p, err := proxyFromURL("main", mainURL)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", mainKey, err)
		}
		s.Proxies = append(s.Proxies, p)
		s.Default = "main"
		s.NoProxy = splitList(noProxy)
		if noProxyKey != EnvEgressNoProxy {
			s.NoProxy, warnings = readNoProxy(noProxyKey, s.NoProxy)
			s.noProxyRead = true
		}
	}
	if feedURL != "" && mainURL == "" {
		p, err := proxyFromURL("feed", feedURL)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", EnvFeedProxy, err)
		}
		s.Proxies = append(s.Proxies, p)
		s.Routes[ClassPublicData] = "feed"
		s.NoProxy = splitList(feedNoProxy)
	}
	r, err := CompileRoutes(s)
	if err != nil {
		key := mainKey
		if mainURL == "" {
			key = EnvFeedProxy
		}
		return nil, nil, fmt.Errorf("%s: %w", key, err)
	}
	return r, warnings, nil
}

// ValidateEnvRoutes checks the environment's route settings without applying
// them (config validation refuses to start on a value the clients would
// ignore).
func ValidateEnvRoutes(getenv func(string) string) error {
	_, _, err := EnvRoutesFrom(getenv)
	return err
}

// proxyFromURL splits credentials out of an environment proxy URL.
func proxyFromURL(id, raw string) (RouteProxy, error) {
	u, err := url.Parse(raw)
	if err != nil {
		// url.Parse quotes the input, which may hold a password.
		return RouteProxy{}, errors.New("not a proxy address; write it as http://host:port")
	}
	p := RouteProxy{ID: id}
	if u.User != nil {
		p.Username = u.User.Username()
		p.Password, _ = u.User.Password()
		u.User = nil
	}
	p.URL = u.String()
	return p, nil
}

func splitList(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// ParseProxyURL checks a proxy address: scheme http, https or socks5, a host,
// an optional port, nothing else. The error never repeats the input.
func ParseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("the proxy address is not a URL")
	}
	switch u.Scheme {
	case "http", schemeHTTPS, "socks5":
	default:
		return nil, errors.New("the proxy address must start with http://, https:// or socks5://")
	}
	if u.User != nil {
		return nil, errors.New("put the proxy user and password in their own fields, not in the address")
	}
	if u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("the proxy address must be scheme://host:port with no path, query or fragment")
	}
	if port := u.Port(); port != "" {
		if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 {
			return nil, errors.New("the proxy port is not valid")
		}
	}
	if isDangerousHost(u.Hostname()) {
		return nil, ErrBlockedDestination
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		if _, hard := hardBlockReason(ip); hard {
			return nil, ErrBlockedDestination
		}
	}
	u.Path = ""
	return u, nil
}

// checkListEntry checks a reach-directly entry.
func checkNoProxyEntry(e string) error {
	if _, _, err := net.ParseCIDR(e); err == nil {
		return nil
	}
	if net.ParseIP(e) != nil {
		return nil
	}
	return checkHostPattern(strings.TrimPrefix(e, "*"))
}

var hostPattern = regexp.MustCompile(`^\.?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

func checkHostPattern(h string) error {
	if len(h) > 253 || !hostPattern.MatchString(h) {
		return fmt.Errorf("%q is not a host name or .suffix", h)
	}
	return nil
}

// normalizeLookupEntry checks a proxy-lookup entry (host or *.suffix; no IP
// literals: an address is judged by the guard, never looked up) and returns
// it lower-cased with a leading "." for a suffix.
func normalizeLookupEntry(e string) (string, error) {
	e = strings.ToLower(strings.TrimSpace(e))
	if net.ParseIP(e) != nil {
		return "", fmt.Errorf("%q is an address; list host names only", e)
	}
	e = strings.TrimPrefix(e, "*")
	if err := checkHostPattern(e); err != nil {
		return "", err
	}
	return e, nil
}

// ParseCABundle checks a PEM bundle and describes its certificates.
func ParseCABundle(pemBytes []byte) (*x509.CertPool, []CACertInfo, error) {
	if len(pemBytes) > MaxCABundleBytes {
		return nil, nil, fmt.Errorf("the CA bundle is larger than %d KB", MaxCABundleBytes>>10)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	var infos []CACertInfo
	rest := pemBytes
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, nil, errors.New("the CA bundle may hold certificates only")
		}
		c, perr := x509.ParseCertificate(b.Bytes)
		if perr != nil {
			return nil, nil, errors.New("the CA bundle holds a certificate that does not parse")
		}
		if !c.IsCA {
			return nil, nil, errors.New("the CA bundle holds a certificate that is not a certificate authority")
		}
		sum := sha256.Sum256(c.Raw)
		infos = append(infos, CACertInfo{Subject: c.Subject.String(), NotAfter: c.NotAfter.UTC().Format("2006-01-02"),
			SHA256: hex.EncodeToString(sum[:])})
		pool.AddCert(c)
		if len(infos) > MaxCABundleCerts {
			return nil, nil, fmt.Errorf("the CA bundle holds more than %d certificates", MaxCABundleCerts)
		}
	}
	if len(strings.TrimSpace(string(rest))) > 0 || len(infos) == 0 {
		return nil, nil, errors.New("the CA bundle is not PEM certificates")
	}
	return pool, infos, nil
}

// CompileRoutes checks settings and builds the route table.
func CompileRoutes(s RouteSettings) (*Routes, error) {
	if len(s.Proxies) > MaxRouteProxies {
		return nil, fmt.Errorf("at most %d proxies", MaxRouteProxies)
	}
	if len(s.NoProxy) > MaxRouteListEntries || len(s.ProxyLookup) > MaxRouteListEntries {
		return nil, fmt.Errorf("at most %d entries per list", MaxRouteListEntries)
	}
	r := &Routes{source: s.Source, proxies: map[string]*routeProxy{}, routes: map[Class]*routeProxy{}}
	if r.source == "" {
		r.source = RouteSourceConsole
	}
	for _, p := range s.Proxies {
		if err := r.addProxy(p); err != nil {
			return nil, err
		}
	}
	for _, id := range s.Held {
		if p := r.proxies[id]; p != nil {
			p.held = true
		}
	}
	if err := r.compileClassRoutes(s.Default, s.Routes); err != nil {
		return nil, err
	}
	if err := r.compileLists(s.NoProxy, s.ProxyLookup, s.noProxyRead); err != nil {
		return nil, err
	}
	if len(s.CABundle) > 0 {
		pool, infos, err := ParseCABundle(s.CABundle)
		if err != nil {
			return nil, err
		}
		r.roots, r.caCerts = pool, infos
	}
	r.settings = s
	r.gen = routeGen.Add(1)
	return r, nil
}

// addProxy validates one proxy and adds it to the table.
func (r *Routes) addProxy(p RouteProxy) error {
	if !proxyIDPattern.MatchString(p.ID) || p.ID == RouteDefault || p.ID == RouteDirect {
		return fmt.Errorf("proxy name %q: use lower-case letters, digits, - and _", p.ID)
	}
	if _, dup := r.proxies[p.ID]; dup {
		return fmt.Errorf("proxy name %q is used twice", p.ID)
	}
	u, err := ParseProxyURL(p.URL)
	if errors.Is(err, ErrBlockedDestination) {
		return fmt.Errorf("proxy %q: the address belongs to this server, or is a loopback, link-local or metadata address; use the proxy's address on your network", p.ID)
	}
	if err != nil {
		return fmt.Errorf("proxy %q: %w", p.ID, err)
	}
	display := u.Scheme + "://" + u.Host
	if p.Username != "" || p.Password != "" {
		if strings.ContainsAny(p.Username, ":\r\n") || len(p.Username) > 256 || len(p.Password) > 1024 {
			return fmt.Errorf("proxy %q: the user name may not hold ':' or line breaks", p.ID)
		}
		u.User = url.UserPassword(p.Username, p.Password)
		if p.Password != "" {
			r.secrets = append(r.secrets, p.Password)
		}
	}
	r.proxies[p.ID] = &routeProxy{id: p.ID, url: u, addr: canonicalAddr(u), display: display}
	r.order = append(r.order, p.ID)
	return nil
}

// pickProxy maps a route value to a proxy; "" and direct mean no proxy.
func (r *Routes) pickProxy(id string) (*routeProxy, error) {
	if id == "" || id == RouteDirect {
		return nil, nil
	}
	p, ok := r.proxies[id]
	if !ok {
		return nil, fmt.Errorf("no proxy named %q", id)
	}
	return p, nil
}

// compileClassRoutes resolves the default and every per-type route.
func (r *Routes) compileClassRoutes(defaultID string, routes map[Class]string) error {
	def, err := r.pickProxy(defaultID)
	if err != nil {
		return err
	}
	for c, v := range routes {
		if !c.Valid() {
			return fmt.Errorf("unknown destination type %q", c)
		}
		if v != "" && v != RouteDefault && v != RouteDirect {
			if _, err := r.pickProxy(v); err != nil {
				return err
			}
		}
	}
	for _, c := range allClasses {
		switch v := routes[c]; v {
		case "", RouteDefault:
			r.routes[c] = def
		default:
			p, _ := r.pickProxy(v)
			r.routes[c] = p
		}
	}
	return nil
}

// compileLists checks the reach-directly and proxy-lookup lists.
// read: noProxy was already checked entry by entry (readNoProxy).
func (r *Routes) compileLists(noProxy, lookup []string, read bool) error {
	for _, e := range noProxy {
		if err := checkNoProxyEntry(strings.ToLower(strings.TrimSpace(e))); err != nil && !read {
			return fmt.Errorf("reach directly: %w", err)
		}
	}
	r.noProxy = (&httpproxy.Config{HTTPProxy: "http://proxy.invalid", HTTPSProxy: "http://proxy.invalid",
		NoProxy: strings.ToLower(strings.Join(noProxy, ","))}).ProxyFunc()
	for _, e := range lookup {
		n, err := normalizeLookupEntry(e)
		if err != nil {
			return fmt.Errorf("names the proxy may look up: %w", err)
		}
		r.lookup = append(r.lookup, n)
	}
	return nil
}

// SetRoutes installs r as the routes in force; nil goes back to the
// environment's routes. Idle connections of every guarded transport are
// closed so the next request takes the new route.
func SetRoutes(r *Routes) {
	if r == nil {
		r = envRoutes
	}
	prev := currentRoutesPtr.Swap(r)
	if prev != r {
		closeGuardedIdleConnections()
	}
}

// EnvironmentRoutes returns the routes of the server environment (nil: none).
func EnvironmentRoutes() *Routes { return envRoutes }

// CurrentRoutes returns the routes in force (nil: every class direct).
func CurrentRoutes() *Routes { return currentRoutesPtr.Load() }

// Source says where r comes from (RouteSourceNone for nil).
func (r *Routes) Source() string {
	if r == nil {
		return RouteSourceNone
	}
	return r.source
}

// Views lists each class's route.
func (r *Routes) Views() []RouteView {
	out := make([]RouteView, 0, len(allClasses))
	for _, c := range allClasses {
		v := RouteView{Class: c}
		if p := r.routeFor(c); p != nil {
			v.ProxyID, v.Proxy = p.id, p.display
		}
		out = append(out, v)
	}
	return out
}

// ProxySendsPassword reports whether proxy id signs in with a non-empty
// password (never the password itself).
func (r *Routes) ProxySendsPassword(id string) bool {
	p := r.proxies[id]
	if p == nil || p.url.User == nil {
		return false
	}
	pw, _ := p.url.User.Password()
	return pw != ""
}

// ProxyAddresses lists the proxies as scheme://host:port (no credentials).
func (r *Routes) ProxyAddresses() map[string]string {
	out := map[string]string{}
	if r == nil {
		return out
	}
	for id, p := range r.proxies {
		out[id] = p.display
	}
	return out
}

// CACerts describes the CA bundle.
func (r *Routes) CACerts() []CACertInfo {
	if r == nil {
		return nil
	}
	return slices.Clone(r.caCerts)
}

func (r *Routes) routeFor(c Class) *routeProxy {
	if r == nil {
		return nil
	}
	return r.routes[c.routed()]
}

// mayLookup reports whether an organization-chosen host the server cannot
// resolve may be resolved by the proxy: a known service of the class, or an
// administrator's entry.
func (r *Routes) mayLookup(c Class, host string) bool {
	if IsKnownService(c, host) {
		return true
	}
	return r != nil && matchHostList(r.lookup, strings.TrimSuffix(strings.ToLower(host), "."))
}

// IsKnownService says whether host is one of the built-in public services of
// a class, as against a name only the administrator's list allows.
func IsKnownService(c Class, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return matchHostList(knownServices[c.routed()], host) || (c.routed() == ClassOther && s3HostPattern.MatchString(host))
}

// matchHostList matches host against exact names and .suffix entries.
func matchHostList(list []string, host string) bool {
	for _, e := range list {
		if strings.HasPrefix(e, ".") {
			if strings.HasSuffix(host, e) {
				return true
			}
		} else if host == e {
			return true
		}
	}
	return false
}

// redact removes every proxy password from s.
func (r *Routes) redact(s string) string {
	if r == nil {
		return s
	}
	for _, p := range r.secrets {
		if p != "" {
			s = strings.ReplaceAll(s, p, "[redacted]")
			s = strings.ReplaceAll(s, url.QueryEscape(p), "[redacted]")
		}
	}
	return s
}

// knownServices are the public services each class reaches that an
// organization may name even when the server cannot resolve them (the proxy
// does). A host name or a .suffix.
var knownServices = map[Class][]string{
	ClassSourceControl: {"github.com", "api.github.com", "uploads.github.com", "codeload.github.com",
		"gitlab.com", "bitbucket.org", "api.bitbucket.org", "dev.azure.com", ".visualstudio.com"},
	ClassAI: {"api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
		".openai.azure.com", "openrouter.ai", "api.mistral.ai", "api.groq.com"},
	ClassTicketing: {".atlassian.net", "api.atlassian.com"},
	ClassImports:   {"api.hackerone.com", "hackerone.com", "api.bugcrowd.com", "api.intigriti.com"},
	ClassNotifications: {"hooks.slack.com", "slack.com", ".webhook.office.com", ".logic.azure.com",
		"api.telegram.org", ".splunkcloud.com"},
	ClassIdentity: {"login.microsoftonline.com", "graph.microsoft.com", "accounts.google.com",
		"oauth2.googleapis.com", "www.googleapis.com", "openidconnect.googleapis.com", "github.com",
		"api.github.com", "token.actions.githubusercontent.com", "gitlab.com", ".okta.com",
		".oktapreview.com", ".auth0.com", ".onelogin.com", "oidc.circleci.com",
		"api.bitbucket.org", "vstoken.actions.githubusercontent.com",
		// AI applications that publish their description there.
		"claude.ai", "vscode.dev"},
	ClassOther: {".r2.cloudflarestorage.com", ".digitaloceanspaces.com",
		".blob.core.windows.net", "storage.googleapis.com"},
}

// KnownServices lists the built-in names of a class (console).
func KnownServices(c Class) []string {
	if c == ClassOther {
		return slices.Concat(s3HostShapes, knownServices[c])
	}
	return slices.Clone(knownServices[c])
}
