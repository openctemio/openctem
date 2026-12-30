package mcpoauth

import (
	"net"
	"net/url"
	"strings"
)

// Installation is what a person needs to know about the public address before
// they connect an application to it.
type Installation struct {
	// Address is the public origin; empty when none is set or it cannot be read.
	Address string
	// Internal: the address plainly leads nowhere from the internet.
	Internal bool
	// SignIn: applications can sign in at this address (NewEndpoints).
	SignIn bool
}

// DescribeInstallation reads the public URL without any look-up. A URL that is
// refused for sign-in is still shown, reduced to its origin: a path, a query,
// user info or an IPv6 zone never leaves the server.
func DescribeInstallation(publicURL string) Installation {
	u, err := url.Parse(strings.TrimSpace(publicURL))
	if err != nil || u.Host == "" || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) {
		return Installation{}
	}
	internal := PlainlyInternal(u.Hostname())
	if e, err := NewEndpoints(publicURL); err == nil {
		return Installation{Address: e.Issuer, Internal: internal, SignIn: true}
	}
	return Installation{Address: u.Scheme + "://" + withoutZone(strings.ToLower(u.Host)), Internal: internal}
}

// withoutZone takes an IPv6 zone, the name of a network interface, out of a
// host and port.
func withoutZone(host string) string {
	zone := strings.Index(host, "%")
	end := strings.LastIndex(host, "]")
	if zone < 0 || end < zone {
		return host
	}
	return host[:zone] + host[end:]
}

// internalSuffixes end names that are never registered on the internet.
var internalSuffixes = []string{".local", ".internal", ".lan", ".home.arpa", ".localdomain"}

// PlainlyInternal reports whether the host shows by itself that the internet
// cannot reach it: a private, link-local or loopback address, a name without a
// dot, or a name with an internal ending. A false answer promises nothing.
func PlainlyInternal(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" {
		return false
	}
	name, _, _ := strings.Cut(host, "%") // an IPv6 zone
	if ip := net.ParseIP(name); ip != nil {
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, s := range internalSuffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}
