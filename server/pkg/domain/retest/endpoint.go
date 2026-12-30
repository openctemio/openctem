package retest

import (
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// Endpoint is where on the network a web finding was seen, read from a URL
// that a tested system may have shaped (a finding's location, the request of
// its evidence, what a sensor says it requested).
type Endpoint struct {
	// Scheme is lower case.
	Scheme string
	// Host is lower case, an IPv6 address without its brackets.
	Host string
	// Port is as written, "" when the URL names none.
	Port string
	// Path is as written; only a path that is valid as a URL gets its usual
	// escaped form. "/" when the URL has none.
	Path string
	// Params are the sorted parameter names, never their values.
	Params []string
	// UserInfo: the URL carried a user name. It is never part of the host.
	UserInfo bool
	// OddHost: the host was written with a character outside ASCII. Host is lower
	// case, and some look-alike letters have a plain one as their lower case.
	OddHost bool
}

// ReadEndpoint is the one reader of a finding's or a re-run's URL. Everything
// that aims at an endpoint, compares two or shows one uses it, so no two
// readers can disagree about the host.
//
// The host and port are read strictly: a backslash, a percent sign, a space, a
// second "@" or a badly written port refuses the URL. The path may hold a
// percent sign that is no escape ("/%%32"): some checks request such a path on
// purpose, and it is compared byte for byte, never decoded.
func ReadEndpoint(raw string) (Endpoint, bool) {
	raw = strings.TrimSpace(raw)
	if strings.ContainsFunc(raw, unicode.IsControl) {
		return Endpoint{}, false
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || !validScheme(scheme) {
		return Endpoint{}, false
	}
	authority, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	if strings.Contains(authority, `\`) || strings.Count(authority, "@") > 1 {
		return Endpoint{}, false
	}
	e := Endpoint{Scheme: strings.ToLower(scheme)}
	if i := strings.Index(authority, "@"); i >= 0 {
		e.UserInfo, authority = true, authority[i+1:]
	}
	e.OddHost = strings.ContainsFunc(authority, func(c rune) bool { return c > unicode.MaxASCII })
	if e.Host, e.Port, ok = readHostPort(authority); !ok {
		return Endpoint{}, false
	}
	tail, _, _ = strings.Cut(tail, "#")
	path, query, _ := strings.Cut(tail, "?")
	e.Path = canonicalPath(path)
	// A parameter that is not valid is left out, the others are kept.
	values, _ := url.ParseQuery(query)
	for name := range values {
		e.Params = append(e.Params, name)
	}
	sort.Strings(e.Params)
	return e, true
}

// Origin is scheme://host[:port], the port as the URL wrote it.
func (e Endpoint) Origin() string {
	host := e.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if e.Port != "" {
		host += ":" + e.Port
	}
	return e.Scheme + "://" + host
}

// Web reports whether the endpoint is http or https.
func (e Endpoint) Web() bool { return e.Scheme == schemeHTTP || e.Scheme == schemeHTTPS }

// PortNumber is the port, the scheme's own when the URL names none (0 when it
// has none either).
func (e Endpoint) PortNumber() int {
	if e.Port != "" {
		n, _ := strconv.Atoi(e.Port)
		return n
	}
	switch e.Scheme {
	case schemeHTTP:
		return 80
	case schemeHTTPS:
		return 443
	}
	return 0
}

// key identifies the endpoint: scheme, host, port (a default port dropped),
// path and parameter names. Values are not compared: a token in the query
// differs between runs and is masked.
func (e Endpoint) key() string {
	port := e.Port
	if (e.Scheme == schemeHTTPS && port == "443") || (e.Scheme == schemeHTTP && port == "80") {
		port = ""
	}
	return e.Scheme + "://" + e.Host + ":" + port + e.Path + "?" + strings.Join(e.Params, "&")
}

func validScheme(s string) bool {
	for i, c := range s {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !letter && (i == 0 || !strings.ContainsRune("0123456789+-.", c)) {
			return false
		}
	}
	return s != ""
}

// readHostPort splits host[:port]. An IPv6 address needs its brackets and has
// no zone; a name has letters, digits, "-", "_" and "." only.
func readHostPort(s string) (host, port string, ok bool) {
	after := ""
	if inner, found := strings.CutPrefix(s, "["); found {
		if host, after, found = strings.Cut(inner, "]"); !found {
			return "", "", false
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" || after != "" && after[0] != ':' {
			return "", "", false
		}
		after = strings.TrimPrefix(after, ":")
	} else {
		host, after, _ = strings.Cut(s, ":")
		if host == "" || strings.ContainsFunc(host, notInHostName) {
			return "", "", false
		}
	}
	if after != "" {
		n, err := strconv.ParseUint(after, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != after {
			return "", "", false
		}
	}
	return strings.ToLower(host), after, true
}

func notInHostName(c rune) bool {
	return !unicode.IsLetter(c) && !unicode.IsDigit(c) && !unicode.IsMark(c) && !strings.ContainsRune("-_.", c)
}

// canonicalPath is a valid path in its usual escaped form (as it was always
// compared), and any other path exactly as written. The two cannot meet: the
// first is always a valid escape, the second never.
func canonicalPath(path string) string {
	if path == "" {
		return "/"
	}
	// Only the path is parsed here, behind a fixed host.
	u, err := url.Parse("http://path.invalid" + path)
	if err != nil {
		return path
	}
	return u.EscapedPath()
}

// EndpointSource says where a retest's target was read from (stable values).
type EndpointSource string

const (
	// EndpointRecorded: the finding's own recorded location.
	EndpointRecorded EndpointSource = "recorded"
	// EndpointEvidence: the request in the finding's detection evidence.
	EndpointEvidence EndpointSource = "evidence"
	// EndpointService: the finding's web service and port. The path is not known.
	EndpointService EndpointSource = "service"
	// EndpointAsset: the asset's address. Neither scheme, port nor path is known.
	EndpointAsset EndpointSource = "asset"
)
