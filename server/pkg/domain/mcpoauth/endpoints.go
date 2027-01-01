package mcpoauth

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MCPPath is the path of the MCP endpoint. Its canonical URI is the OAuth
// resource every MCP token is issued for.
const MCPPath = "/api/v1/mcp"

// Well-known paths (RFC 9728 §3, RFC 8414 §3).
const (
	ProtectedResourceMetadataPath   = "/.well-known/oauth-protected-resource"
	AuthorizationServerMetadataPath = "/.well-known/oauth-authorization-server"
)

// Endpoints are the public identifiers of the MCP resource and of the
// authorization server, all derived from the platform's public origin.
type Endpoints struct {
	// Issuer is the authorization server's issuer identifier: the public
	// origin, no path and no trailing slash.
	Issuer string
	// Resource is the canonical URI of the MCP endpoint (RFC 8707 resource,
	// RFC 9728 resource).
	Resource string
	// ResourceMetadata is the URL of the Protected Resource Metadata for
	// Resource, with the path inserted after the well-known prefix.
	ResourceMetadata string
}

// NewEndpoints derives the endpoints from the public origin (APP_URL).
//
// The origin must be an absolute https URL with no path, query, fragment or
// user info; plain http is accepted only for a loopback host (local
// development). The issuer has no path so that every MCP client finds the
// authorization server metadata at the first well-known location it tries.
func NewEndpoints(publicURL string) (Endpoints, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(publicURL), "/"))
	if err != nil || u.Host == "" {
		return Endpoints{}, fmt.Errorf("%w: public URL must be an absolute URL", shared.ErrValidation)
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme == schemeHTTPS:
	case scheme == schemeHTTP && isLoopbackHost(u.Hostname()):
	default:
		return Endpoints{}, fmt.Errorf("%w: public URL must use https", shared.ErrValidation)
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return Endpoints{}, fmt.Errorf("%w: public URL must be an origin (no path, query, fragment or user info)", shared.ErrValidation)
	}
	if strings.Contains(u.Host, "%") {
		// An IPv6 zone means something on one machine only.
		return Endpoints{}, fmt.Errorf("%w: public URL must not have an IPv6 zone", shared.ErrValidation)
	}
	issuer := scheme + "://" + strings.ToLower(u.Host)
	return Endpoints{
		Issuer:           issuer,
		Resource:         issuer + MCPPath,
		ResourceMetadata: issuer + ProtectedResourceMetadataPath + MCPPath,
	}, nil
}

// Each organization also has its own address under the shared one,
// <Resource>/o/<organization id>, a separate OAuth resource. A token is good
// at the address it was issued for, and an own address only leads into its own
// organization.
const ownAddressInfix = "/o/"

// OwnAddressURL is the URL of an organization's own address under one of the
// shared URLs (the resource or its metadata).
func OwnAddressURL(sharedURL string, tenantID shared.ID) string {
	return sharedURL + ownAddressInfix + tenantID.String()
}

// ResourceFor returns the canonical URI of one organization's own address.
func (e Endpoints) ResourceFor(tenantID shared.ID) string {
	return OwnAddressURL(e.Resource, tenantID)
}

// MetadataFor returns the Protected Resource Metadata URL of that address.
func (e Endpoints) MetadataFor(tenantID shared.ID) string {
	return OwnAddressURL(e.ResourceMetadata, tenantID)
}

// ParseResource reports which MCP address raw names: nil for the shared one,
// the organization of an own address otherwise.
//
// SECURITY: scheme and host are compared case-insensitively and one trailing
// slash is ignored (MCP: servers SHOULD accept uppercase scheme and host). The
// path must be written exactly: no percent encoding, dot segment, double
// slash, query or fragment, and the organization id in one spelling only.
// Whether the organization exists is not asked here.
func (e Endpoints) ParseResource(raw string) (*shared.ID, bool) {
	if strings.Contains(raw, "#") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host) != e.Issuer {
		return nil, false
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	if path == MCPPath {
		return nil, true
	}
	key, ok := strings.CutPrefix(path, MCPPath+ownAddressInfix)
	if !ok {
		return nil, false
	}
	tenantID, ok := ParseAddressKey(key)
	if !ok {
		return nil, false
	}
	return &tenantID, true
}

// ParseAddressKey reads the organization id of an own address. Only the
// canonical lowercase form is an address.
func ParseAddressKey(key string) (shared.ID, bool) {
	id, err := shared.IDFromString(key)
	if err != nil || id.String() != key {
		return shared.ID{}, false
	}
	return id, true
}

// Origin returns the issuer as a browser origin (the same string).
func (e Endpoints) Origin() string { return e.Issuer }

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// URI schemes.
const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)
