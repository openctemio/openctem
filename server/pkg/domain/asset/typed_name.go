package asset

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Names a person types (docs/architecture/asset-identity-resolution.md,
// "Names typed by hand"): a name entered through the create or edit request
// must be a name of its type. NormalizeName keeps cleaning what scanners and
// imports report and never refuses; this check is for the hand-entered path
// only, so nothing a person typed is rewritten into something else.

// NameProblem says why a typed name is not a name of its type.
type NameProblem string

const (
	// NameNotHostname: a domain or subdomain that is not a host name.
	NameNotHostname NameProblem = "not_a_host_name"
	// NameNotIPAddress: an IP address asset that is not an address.
	NameNotIPAddress NameProblem = "not_an_ip_address"
	// NameNotURL: a web asset whose name is not a web address.
	NameNotURL NameProblem = "not_a_url"
	// NameNotPort: an open port that is not host:port.
	NameNotPort NameProblem = "not_a_port"
	// NameNotCIDR: a network written as an address range that is not one.
	NameNotCIDR NameProblem = "not_a_cidr"
)

// The sub-types whose name has a form, and the words of a web address and of
// an open port.
const (
	typedSubTypeWebsite       = "website"
	typedSubTypeDiscoveredURL = "discovered_url"
	typedSubTypeOpenPort      = "open_port"
	schemeHTTP                = "http"
	schemeHTTPS               = "https"
	transportTCP              = "tcp"
	transportUDP              = "udp"
	transportSCTP             = "sctp"
)

// InvalidNameError is a typed name refused by CheckTypedName. It is a
// shared.ErrValidation.
type InvalidNameError struct {
	Problem NameProblem
}

// Message is the sentence about the name field, without the field name.
func (e *InvalidNameError) Message() string {
	switch e.Problem {
	case NameNotHostname:
		return "must be a host name such as example.com"
	case NameNotIPAddress:
		return "must be an IPv4 or IPv6 address such as 192.0.2.10"
	case NameNotURL:
		return "must be a web address such as https://app.example.com"
	case NameNotPort:
		return "must be a host and a port such as 192.0.2.10:443"
	case NameNotCIDR:
		return "must be an address range such as 192.0.2.0/24"
	default:
		return "is not valid for this type"
	}
}

func (e *InvalidNameError) Error() string { return "name " + e.Message() }

// Unwrap makes the error a shared.ErrValidation.
func (e *InvalidNameError) Unwrap() error { return shared.ErrValidation }

// CheckTypedName reports whether a name a person typed is a name of the
// asset type: a host name for a domain, an address for an IP address, a web
// address for a website, an HTTP service or a discovered URL, host:port for
// an open port, and a real range for a network written as one. Types whose
// name is free text (a host, an application, a repository, ...) are not
// checked. What NormalizeName documents as cleanup (letter case, a scheme, a
// port or a path around a host name, a trailing dot) is accepted; anything
// else is refused with an *InvalidNameError and never trimmed away.
func CheckTypedName(name string, assetType AssetType, subType string) error {
	name = commonNormalize(name)
	if name == "" {
		return nil
	}
	if core, st := ResolveTypeAlias(assetType); core != assetType {
		assetType = core
		if subType == "" {
			subType = st
		}
	}

	var problem NameProblem
	switch assetType {
	case AssetTypeDomain, AssetTypeSubdomain:
		if !typedHostname(name) {
			problem = NameNotHostname
		}
	case AssetTypeIPAddress:
		if net.ParseIP(normalizeIPAddress(name)) == nil {
			problem = NameNotIPAddress
		}
	case AssetTypeService:
		problem = serviceNameProblem(name, subType)
	case AssetTypeApplication:
		if subType == typedSubTypeWebsite && !typedURL(name) {
			problem = NameNotURL
		}
	case AssetTypeNetwork:
		if writtenAsRange(name) {
			if _, _, err := net.ParseCIDR(name); err != nil {
				problem = NameNotCIDR
			}
		}
	}
	if problem == "" {
		return nil
	}
	return &InvalidNameError{Problem: problem}
}

func serviceNameProblem(name, subType string) NameProblem {
	// A cloud resource identifier names a managed service whatever its kind.
	if _, ok := normalizeCloudResourceID(name); ok {
		return ""
	}
	switch subType {
	case serviceSubTypeHTTP, typedSubTypeDiscoveredURL:
		if !typedURL(name) {
			return NameNotURL
		}
	case typedSubTypeOpenPort:
		if !typedPort(name) {
			return NameNotPort
		}
	}
	return ""
}

// typedHostname reports whether a typed domain name is a host name once the
// documented cleanup is applied, and not an IP address.
func typedHostname(name string) bool {
	host := stripPort(stripProtocol(name))
	if idx := strings.Index(host, "/"); idx > 0 {
		host = host[:idx]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if net.ParseIP(host) != nil {
		return false
	}
	return ValidHostname(host)
}

// typedHost reports whether host is an IP address or a host name of one or
// more labels (an intranet name has one).
func typedHost(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	ascii, err := hostnameIDNA.ToASCII(host)
	if err != nil || ascii == "" || len(ascii) > maxHostnameLen {
		return false
	}
	for _, l := range strings.Split(ascii, ".") {
		if !validLabel(l) {
			return false
		}
	}
	return true
}

// typedURL reports whether a typed web address is an http or https URL (the
// scheme may be left out) with a host and, when given, a real port.
func typedURL(name string) bool {
	in := name
	if !strings.Contains(in, "://") {
		in = "https://" + in
	}
	u, err := url.Parse(in)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	if s := strings.ToLower(u.Scheme); s != schemeHTTP && s != schemeHTTPS {
		return false
	}
	if p := u.Port(); p != "" && !validPort(p) {
		return false
	}
	return typedHost(u.Hostname())
}

// typedPort reports whether a typed open port is host:port with an optional
// protocol ("192.0.2.10:443", "db.example.com:5432/tcp", "[2001:db8::1]:22").
func typedPort(name string) bool {
	parts := strings.Split(normalizePortIdentifier(name), ":")
	if len(parts) < 3 {
		return false
	}
	proto, port := parts[len(parts)-1], parts[len(parts)-2]
	host := strings.Join(parts[:len(parts)-2], ":")
	switch proto {
	case transportTCP, transportUDP, transportSCTP:
	default:
		return false
	}
	return validPort(port) && typedHost(host)
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// writtenAsRange reports whether a network name is written as an address
// range ("10.0.0.0/33"): only address characters before a "/". A network
// called by a plain name ("corp-lan") is not.
func writtenAsRange(name string) bool {
	addr, _, ok := strings.Cut(name, "/")
	if !ok || addr == "" {
		return false
	}
	for _, r := range addr {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}
