package scope

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
)

// What a URL exclusion means to a tool that opens a site by itself (a crawler,
// a template scanner): a path of the site it must not request, or the whole
// site, which it is then not given.

// WebSite is one http(s) site: scheme, host and port.
type WebSite struct {
	Scheme, Host, Port string
}

// String is the site as a URL, without the default port.
func (s WebSite) String() string {
	host := s.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if s.Port != (webURL{}).portOn(s.Scheme) {
		host = net.JoinHostPort(s.Host, s.Port)
	}
	return s.Scheme + "://" + host
}

// WebSites are the sites a web tool opens for a target: a URL's own, both
// schemes on the port of a host:port, and the default port of both schemes for
// a host or an address. A range, a wildcard or anything else has none.
func WebSites(target string) []WebSite {
	t := SingleAddress(strings.TrimSpace(target))
	if u, ok := splitWebURL(t); ok {
		if u.scheme == "*" {
			return nil
		}
		return []WebSite{{u.scheme, u.host, u.portOn(u.scheme)}}
	}
	host, port := strings.Trim(t, "[]"), ""
	if h, p, err := net.SplitHostPort(t); err == nil {
		host, port = h, p
	}
	host = strings.ToLower(host)
	if _, err := netip.ParseAddr(host); err != nil && (!hostnameOnly(host) || strings.Contains(host, "*")) {
		return nil
	}
	if host == "" {
		return nil
	}
	u := webURL{port: port}
	return []WebSite{{schemeHTTP, host, u.portOn(schemeHTTP)}, {schemeHTTPS, host, u.portOn(schemeHTTPS)}}
}

// SingleAddress is the address of a range of one ("192.0.2.7/32"), and any other
// target as it is.
func SingleAddress(target string) string {
	if strings.ContainsAny(target, "/-") {
		if r, ok := ipset.Parse(target); ok && r.Lo == r.Hi {
			return r.Lo.String()
		}
	}
	return target
}

// TargetPath is the path of an http(s) URL as written, "" for any other target.
func TargetPath(target string) string {
	u, _ := splitWebURL(target)
	return u.path
}

// RefFor names the exclusion as the rule that removed value.
func (e *Exclusion) RefFor(value string) RuleRef {
	r := RuleRef{Kind: RuleExclusion, ID: e.ID().String(), Pattern: e.pattern}
	if e.exclusionType == ExclusionTypeURL {
		_, r.PathUnreadable = e.urlRule().compare(ParseExclusionValue(value))
	}
	return r
}

// WebHost is a host prepared for WebDenyPathOn.
type WebHost struct {
	raw  string
	text string // in lower case, without brackets
	key  webHostKey
}

// ParseWebHost prepares a host name or address.
func ParseWebHost(host string) WebHost {
	text := strings.ToLower(strings.Trim(host, "[]"))
	return WebHost{host, text, newWebHostKey(text, strings.TrimSuffix(text, "."))}
}

// String is the host as given.
func (h WebHost) String() string { return h.raw }

// WebDenyPath is WebDenyPathOn for one host.
func (e *Exclusion) WebDenyPath(host string) (path string, ok bool) {
	return e.WebDenyPathOn(ParseWebHost(host))
}

// WebDenyPathOn is the path a URL exclusion keeps a web tool out of on host, on
// every port: its path, cut before the first "*". ok is false when the
// exclusion is not a URL one, names another host, or covers a whole site
// (CoversSite).
func (e *Exclusion) WebDenyPathOn(host WebHost) (path string, ok bool) {
	if e == nil || e.exclusionType != ExclusionTypeURL {
		return "", false
	}
	r := e.urlRule()
	if r.deny == "" || r.deny == "/" || !r.onHost(host) {
		return "", false
	}
	return r.deny, true
}

// siteValues are what an exclusion of a site is compared with: the host, and
// the root with and without its slash.
type siteValues struct {
	host       WebHost
	root, path *ExclusionValue
}

func (s WebSite) values() siteValues {
	return siteValues{ParseWebHost(s.Host), ParseExclusionValue(s.String()), ParseExclusionValue(s.String() + "/")}
}

// SiteExclusion is the first URL exclusion that covers the whole site
// (CoversSite), nil when none does.
func SiteExclusion(exclusions []*Exclusion, s WebSite) *Exclusion {
	v := s.values()
	for _, e := range exclusions {
		if e.coversSite(s, v) {
			return e
		}
	}
	return nil
}

// CoversSite reports whether a URL exclusion covers a whole site: its root, or
// a path that has nothing before its first "*", which no deny path can say.
func (e *Exclusion) CoversSite(s WebSite) bool { return e.coversSite(s, s.values()) }

func (e *Exclusion) coversSite(s WebSite, v siteValues) bool {
	if e.namesSite(v) {
		return true
	}
	if e == nil || e.exclusionType != ExclusionTypeURL {
		return false
	}
	r := e.urlRule()
	return r.deny == "/" && (r.url.scheme == "*" || r.url.scheme == s.Scheme) && r.url.portOn(s.Scheme) == s.Port && r.onHost(v.host)
}

// SiteExclusions are the URL exclusions that cover a whole site.
func SiteExclusions(exclusions []*Exclusion) []*Exclusion {
	var out []*Exclusion
	for _, e := range exclusions {
		if e != nil && e.exclusionType == ExclusionTypeURL && e.urlRule().deny == "/" {
			out = append(out, e)
		}
	}
	return out
}

// WholeSiteHost is the host of a URL pattern that covers a whole site, as the
// exclusion type and pattern that name it. ok is false for any other pattern
// and for a host with a "*" inside.
func WholeSiteHost(pattern string) (typ ExclusionType, host string, ok bool) {
	r := newURLRule(pattern)
	host = strings.TrimSuffix(r.url.host, ".")
	if r.deny != "/" || host == "" {
		return "", "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ExclusionTypeIPAddress, host, true
	}
	if strings.Contains(strings.TrimPrefix(host, "*."), "*") {
		return "", "", false
	}
	return ExclusionTypeDomain, host, true
}

// PartOfHost is the first of sites (SiteExclusions) that covers a site of host,
// on any scheme and port, nil when none does.
func PartOfHost(sites []*Exclusion, host WebHost) *Exclusion {
	for _, e := range sites {
		if e.urlRule().onHost(host) {
			return e
		}
	}
	return nil
}

// MayCoverPath reports whether a URL exclusion may cover one of paths on its
// host, whatever the scheme, port and query. One that cannot be read may cover
// any path.
func (e *Exclusion) MayCoverPath(paths ...string) bool {
	r := e.urlRule()
	return !r.inParts || slices.ContainsFunc(paths, func(p string) bool {
		covered, _ := r.coversPath(pathReadings(strings.ToLower(p)))
		return covered
	})
}

// WebHostIn reports whether the host of a URL or path exclusion is, or may be,
// an address of r.
func (e *Exclusion) WebHostIn(r ipset.Range) bool {
	host := ""
	switch e.exclusionType {
	case ExclusionTypeURL:
		host = e.urlRule().url.host
	case ExclusionTypePath:
		host = hostOfPattern(e.HostPattern())
	default:
		return false
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ipset.Of(r).Contains(a)
	}
	// A "*" among digits, or in an IPv6 address, may stand for any of them.
	return strings.Contains(host, "*") && (strings.Contains(host, ":") || strings.Trim(host, "0123456789.*") == "")
}

// NamesNoPath reports whether a URL exclusion covers the site only because
// nothing in it says where its path starts ("/*.pdf"), not because it names the
// site.
func (e *Exclusion) NamesNoPath(s WebSite) bool {
	v := s.values()
	return e.coversSite(s, v) && !e.namesSite(v)
}

func (e *Exclusion) namesSite(v siteValues) bool {
	return e != nil && e.exclusionType == ExclusionTypeURL && (e.MatchesValue(v.root) || e.MatchesValue(v.path))
}

// denyPath is the deny path of a pattern, "" when it has none: a fragment is
// never sent.
func (u webURL) denyPath() string {
	if u.fragment != "" {
		return ""
	}
	// "*" ends the path, and so do characters a deny path cannot hold.
	path := strings.NewReplacer("%2f", "/", "%5c", "/", "%2a", "*", "%3f", "*", "%23", "*").Replace(u.path)
	path, _, _ = strings.Cut(path, "*")
	deny, err := normalizedURLPath(path)
	if err != nil {
		return "/"
	}
	if deny = strings.TrimRight(deny, "/"); deny == "" {
		return "/"
	}
	return deny
}

func (r *urlRule) onHost(h WebHost) bool {
	return h.text != "" && (r.host.covers(h.key) || strings.Contains(r.url.host, "*") && globMatch(r.url.host, h.text))
}
