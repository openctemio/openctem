package scope

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/openctemio/ctis/v2/weburl"
)

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// urlRule is the EXCLUSION test of a URL pattern, parsed once. A value the
// pattern text matches is excluded; so is any other http(s) URL of the same
// place, compared part by part:
//
//   - scheme: as written; "*://" is http and https;
//   - host: as a domain exclusion compares it (matchDomain), or one address in
//     any spelling;
//   - port: the scheme's default when none is written;
//   - path: normalized, without regard to case, in every reading a server may
//     have (pathReadings). "/admin" and "/admin/*" are that
//     path and everything under it, in whole segments (never
//     "/administrator"); no path is the whole site; any other "*" is any text.
//     A path of the value that cannot be read counts as excluded;
//   - query and fragment: only when the pattern has one, and then only on its
//     own path. User info of the value is never compared.
//
// Excluding too much is the safe side here. Scope entries, where it is not,
// use matchURLPrefix and matchWildcard.
type urlRule struct {
	text textRule
	// url is the pattern in parts. inParts is false for a pattern that is no
	// http(s) URL, has user info or has a path that cannot be read: only its text
	// is compared.
	url     webURL
	inParts bool
	host    webHostKey
	want    string // the path
	tree    string // the path whose whole tree is covered, when under
	under   bool
	deny    string // deny path of web tools, "/" for the whole site, "" for none
}

func newURLRule(pattern string) *urlRule {
	r := &urlRule{text: newTextRule(pattern)}
	var ok bool
	if r.url, ok = splitWebURL(pattern); !ok {
		return r
	}
	r.host = newWebHostKey(r.url.host, r.url.host)
	r.deny = r.url.denyPath()
	want, err := normalizedURLPath(r.url.path)
	if err != nil || r.url.user {
		return r
	}
	r.inParts, r.want = true, want
	tree, star := strings.CutSuffix(want, "/*")
	r.tree = strings.TrimSuffix(tree, "/")
	r.under = star || r.url.query == "" && r.url.fragment == ""
	return r
}

// matchURLExclusion tests one value against one pattern.
func matchURLExclusion(pattern, value string) bool {
	covered, _ := newURLRule(pattern).compare(ParseExclusionValue(value))
	return covered
}

// compare reports whether the rule excludes v, and whether only because its
// path cannot be read. The cheap parts come first: a list of exclusions is
// compared with every target of a scan.
func (r *urlRule) compare(v *ExclusionValue) (covered, unreadable bool) {
	u := v.webURL()
	if r.text.matches(u.text) {
		return true, false
	}
	if !u.ok || !r.inParts || r.url.scheme != "*" && r.url.scheme != u.url.scheme ||
		r.url.portOn(u.url.scheme) != u.url.portOn(u.url.scheme) || !r.host.covers(u.host) {
		return false, false
	}
	if q := r.url.query; q != "" && !globMatch(q, u.url.query) {
		return false, false
	}
	if f := r.url.fragment; f != "" && !globMatch(f, u.url.fragment) {
		return false, false
	}
	return r.coversPath(u.readings())
}

// coversPath reports whether the rule's path covers one of the readings of a
// path (pathReadings), and whether only because it cannot be read.
func (r *urlRule) coversPath(readings []string) (covered, unreadable bool) {
	for _, path := range readings {
		if path == "" {
			return true, true
		}
		if globMatch(r.want, path) || r.under && (globMatch(r.tree, path) || globMatch(r.tree+"/*", path)) {
			return true, false
		}
	}
	return false, false
}

// ExclusionValue is a value to test against many exclusions; it is parsed as a
// URL once, and only when a URL exclusion asks.
type ExclusionValue struct {
	raw string
	web *urlValue
}

// ParseExclusionValue prepares value. The result is for one goroutine.
func ParseExclusionValue(value string) *ExclusionValue { return &ExclusionValue{raw: value} }

type urlValue struct {
	text  string // the value in lower case
	url   webURL
	ok    bool // an http(s) URL with one scheme
	host  webHostKey
	paths []string
}

func (v *ExclusionValue) webURL() *urlValue {
	if v.web == nil {
		u := &urlValue{text: strings.ToLower(v.raw)}
		if u.url, u.ok = splitWebURL(v.raw); u.ok && u.url.scheme != "*" {
			u.host = newWebHostKey(u.url.host, strings.TrimSuffix(u.url.host, "."))
		} else {
			u.ok = false
		}
		v.web = u
	}
	return v.web
}

// readings are the pathReadings of the value, read once.
func (u *urlValue) readings() []string {
	if u.paths == nil {
		u.paths = pathReadings(u.url.path)
	}
	return u.paths
}

// encodedSlashes are the slashes of a path in lower case that some servers
// decode and some do not.
var encodedSlashes = strings.NewReplacer("%2f", "/", "%5c", "/")

// pathReadings are the paths a server may read for an escaped path in lower
// case ("" for one that cannot be read). Some read an encoded slash as a slash,
// and some drop the parameters of a segment ("/admin;v=1", "/a/..;/admin")
// before they resolve it; others do neither. A path is excluded when any
// reading is.
func pathReadings(escaped string) []string {
	var out []string
	for _, raw := range []string{escaped, encodedSlashes.Replace(escaped)} {
		for _, p := range []string{raw, withoutParameters(raw)} {
			if n, _ := normalizedURLPath(p); !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// withoutParameters cuts every segment of path at its first ";".
func withoutParameters(path string) string {
	path = strings.ReplaceAll(path, "%3b", ";")
	if !strings.Contains(path, ";") {
		return path
	}
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		segs[i], _, _ = strings.Cut(seg, ";")
	}
	return strings.Join(segs, "/")
}

// ExclusionPattern is an exclusion's type and pattern, ready to be compared
// with many values.
type ExclusionPattern struct {
	typ     ExclusionType
	pattern string
	url     *urlRule
}

// CompileExclusionPattern prepares a pattern for MatchesExclusionPattern's test.
func CompileExclusionPattern(typ ExclusionType, pattern string) ExclusionPattern {
	p := ExclusionPattern{typ: typ, pattern: pattern}
	if typ == ExclusionTypeURL {
		p.url = newURLRule(pattern)
	}
	return p
}

// Matches is MatchesExclusionPattern.
func (p ExclusionPattern) Matches(v *ExclusionValue) bool {
	if p.url != nil {
		covered, _ := p.url.compare(v)
		return covered
	}
	return MatchesExclusionPattern(p.typ, p.pattern, v.raw)
}

// MatchesValue is Matches for a value tested against many exclusions.
func (e *Exclusion) MatchesValue(v *ExclusionValue) bool {
	if e.exclusionType == ExclusionTypeURL {
		covered, _ := e.urlRule().compare(v)
		return covered
	}
	return e.Matches(v.raw)
}

// urlRule is the parsed pattern of a URL exclusion, kept from its creation.
func (e *Exclusion) urlRule() *urlRule {
	if e.url != nil {
		return e.url
	}
	return newURLRule(e.pattern)
}

func parsedURLRule(typ ExclusionType, pattern string) *urlRule {
	if typ != ExclusionTypeURL {
		return nil
	}
	return newURLRule(pattern)
}

// textRule is matchWildcard with a pattern prepared once.
type textRule struct {
	exact, prefix, suffix string
	tree, star            bool
}

func newTextRule(pattern string) textRule {
	r := textRule{exact: strings.ToLower(pattern)}
	if p, ok := strings.CutSuffix(r.exact, "/*"); ok {
		r.prefix, r.tree = p, true
	} else if strings.Count(r.exact, "*") == 1 {
		r.prefix, r.suffix, r.star = strings.Cut(r.exact, "*")
	}
	return r
}

// matches takes the value in lower case.
func (r textRule) matches(value string) bool {
	switch {
	case value == r.exact:
		return true
	case r.tree:
		rest, ok := strings.CutPrefix(value, r.prefix)
		return ok && (rest == "" || rest[0] == '/')
	case r.star:
		return strings.HasPrefix(value, r.prefix) && strings.HasSuffix(value, r.suffix)
	}
	return false
}

// webHostKey is the host of a URL as it is compared: one address, or a name as
// matchDomain reads it.
type webHostKey struct {
	addr netip.Addr
	name string // "" when it is no host name
	dot  string // "." + name
	wild bool
}

// newWebHostKey reads host; addr is its text when it may be an address.
func newWebHostKey(host, addr string) webHostKey {
	var k webHostKey
	if a, err := netip.ParseAddr(addr); err == nil {
		k.addr = a.Unmap()
	}
	if k.wild, k.name = splitDomainWildcard(host); !hostnameOnly(k.name) {
		k.name = ""
	}
	k.dot = "." + k.name
	return k
}

// covers reports whether a pattern's host covers the host of a value.
func (k webHostKey) covers(v webHostKey) bool {
	switch {
	case k.addr.IsValid():
		return k.addr == v.addr
	case k.name == "" || v.name == "":
		return false
	case !k.wild:
		return !v.wild && v.name == k.name
	}
	return v.name == k.name || strings.HasSuffix(v.name, k.dot)
}

// webURL is an http(s) URL in lower case, cut into its parts. The rest (path,
// query, fragment) is kept as written.
type webURL struct {
	scheme, host, port, path, query, fragment string
	user                                      bool
}

// splitWebURL cuts a value or a pattern ("*://host/path*") into its parts; ok
// is false when it is not an http(s) URL with a host.
func splitWebURL(s string) (webURL, bool) {
	scheme, rest, ok := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "://")
	if !ok || (scheme != schemeHTTP && scheme != schemeHTTPS && scheme != "*") {
		return webURL{}, false
	}
	// Clients read "\" as "/" in an http(s) URL.
	rest = strings.ReplaceAll(rest, `\`, "/")
	rest, fragment, _ := strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	authority, path, _ := strings.Cut(rest, "/")
	at := strings.LastIndex(authority, "@")
	u, err := url.Parse("http://" + authority[at+1:])
	if err != nil || u.Hostname() == "" {
		return webURL{}, false
	}
	return webURL{scheme: scheme, host: u.Hostname(), port: strings.TrimLeft(u.Port(), "0"), path: "/" + path,
		query: query, fragment: fragment, user: at >= 0}, true
}

// portOn is the port of u, or the default of scheme.
func (u webURL) portOn(scheme string) string {
	switch {
	case u.port != "":
		return u.port
	case scheme == schemeHTTP:
		return "80"
	}
	return "443"
}

func normalizedURLPath(path string) (string, error) {
	u, err := url.Parse("http://h" + path)
	if err != nil {
		return "", err
	}
	n, err := weburl.NormalizePath(u.EscapedPath())
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(strings.ToLower(n), "%2a", "*"), nil
}

// globMatch reports whether s matches pattern, where "*" is any text, also
// none.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	first, last := parts[0], parts[len(parts)-1]
	if !strings.HasPrefix(s, first) || !strings.HasSuffix(s, last) {
		return false
	}
	s = s[len(first):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return true
}
