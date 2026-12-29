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
	"time"
)

// ErrRedirectRefused is the answer of a client that follows no redirect.
var ErrRedirectRefused = errors.New("redirect refused")

// PublicOnlyHTTPClient returns a client that reaches public addresses over
// https and nothing else. The private ranges opened on the server or in the
// console, the development switch, WithInstancePrivate and the operator's
// proxy lookup list do not apply to it. Redirects are refused, so a request
// and the secret in it go to the host that was entered. The dial is the one of
// SafeHTTPClient: one lookup, every answer checked, the checked address
// connected to.
func PublicOnlyHTTPClient(timeout time.Duration, opts ...ClientOption) *http.Client {
	return newPublicOnlyClient(timeout, defaultDialer, opts...)
}

func newPublicOnlyClient(timeout time.Duration, d guardedDialer, opts ...ClientOption) *http.Client {
	c := newSafeHTTPClient(timeout, publicOnlyDialer(d), opts...)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirectRefused }
	return c
}

func publicOnlyDialer(d guardedDialer) guardedDialer {
	d.publicOnly, d.privateOK, d.perRequest = true, false, false
	return d
}

// CheckPublicURL checks the shape of an address for PublicOnlyHTTPClient:
// https, a host, no user name or password, no blocked alias, and no address
// literal outside the public ranges. It looks nothing up: the client judges a
// name when it connects.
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
	if ip := net.ParseIP(host); ip != nil && isIPBlockedStrict(ip) {
		return fmt.Errorf("ssrf guard: %w", ErrBlockedDestination)
	}
	return nil
}
