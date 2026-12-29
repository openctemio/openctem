package httpsec

// Destinations an organization enters for its own sign-in provider
// (docs/specs/organization-provider-addresses.md). The operator's settings
// open private ranges, and names the proxy may look up, for the platform's own
// work: none of them applies here.

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
)

// ErrRedirectRefused is the answer of a client that follows no redirect.
var ErrRedirectRefused = errors.New("redirect refused")

// PublicOnlyHTTPClient returns a client that reaches public addresses over
// https and nothing else. The private ranges opened on the server or in the
// console, the development switch, WithInstancePrivate and the operator's
// proxy lookup list do not apply to it. Redirects are refused, so a request
// and the secret in it go to the host that was entered. The dial is the one of
// SafeHTTPClient: one lookup, every answer checked, the checked address
// connected to. It takes the route of the sign-in providers and counts in a
// class of its own (ClassOrganizationIdentity).
func PublicOnlyHTTPClient(timeout time.Duration, opts ...ClientOption) *http.Client {
	return newPublicOnlyClient(timeout, defaultDialer, opts...)
}

func newPublicOnlyClient(timeout time.Duration, d guardedDialer, opts ...ClientOption) *http.Client {
	own := func(o *clientOptions) { o.class = ClassOrganizationIdentity }
	c := newSafeHTTPClient(timeout, publicOnlyDialer(d), append(slices.Clone(opts), own)...)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirectRefused }
	return c
}

func publicOnlyDialer(d guardedDialer) guardedDialer {
	d.publicOnly, d.privateOK, d.perRequest = true, false, false
	return d
}

// CheckPublicURL checks the shape of an address for PublicOnlyHTTPClient:
// https, a host in ASCII, no user name or password, no blocked alias, and no
// address outside the public ranges or in a spelling only some programs read
// as one. It looks nothing up: the client judges a name when it connects.
func CheckPublicURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid URL") // the parser's text repeats the input
	}
	if u.Scheme != schemeHTTPS {
		return errors.New("must use https")
	}
	host := u.Hostname()
	if host == "" || u.User != nil {
		return errors.New("must have a host and no credentials")
	}
	if isDangerousHost(host) {
		return fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
	}
	if strings.ContainsFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) {
		return errors.New("must write the host in its punycode form (xn--...)")
	}
	ip := net.ParseIP(host)
	if (ip != nil && isIPBlockedStrict(ip)) || (ip == nil && looksLikeAddress(host)) {
		return fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
	}
	return nil
}

// looksLikeAddress reports whether host, which is no address in its plain
// form, is one to a browser: an IPv6 address with a zone, or a name whose last
// label is a number (127.1, 2130706433, 0x7f000001).
func looksLikeAddress(host string) bool {
	if strings.Contains(host, "%") {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	last := host[strings.LastIndex(host, ".")+1:]
	return strings.HasPrefix(last, "0x") || strings.Trim(last, "0123456789") == ""
}
