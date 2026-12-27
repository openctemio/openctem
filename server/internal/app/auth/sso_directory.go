package auth

// Entra ID directories by domain (spec:
// server/docs/specs/identity-provider-sign-in.md, R7, R8, R20). People know
// their domain, sign-in is pinned to the directory's GUID. The domain is looked
// up once, the person sees the GUID and saves it; the domain is kept only to
// say later that it moved. A lookup never changes a connection.
//
// Threat model: the domain is untrusted text placed in a URL. It must be a
// plain DNS name (no scheme, port, path or percent sign), the host is always
// Microsoft's, and the request goes through the outbound guard of every
// identity provider call.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// directoryDomainKey is the provider metadata field that keeps the domain a
// directory was found by.
const directoryDomainKey = "directory_domain"

var (
	// ErrDirectoryDomainInvalid is text that is not a domain name.
	ErrDirectoryDomainInvalid = errors.New("not a domain name")
	// ErrDirectoryNotFound is a domain that belongs to no single directory.
	ErrDirectoryNotFound = errors.New("no directory for this domain")
	// ErrDirectoryUnreachable is a lookup that got no usable answer.
	ErrDirectoryUnreachable = errors.New("the directory lookup got no answer")
	// ErrDirectoryDomainMismatch is a domain saved with another directory's id.
	ErrDirectoryDomainMismatch = errors.New("the domain belongs to another directory")
)

var directoryDomainPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$`)

// normalizeDirectoryDomain returns the domain in lower case, or
// ErrDirectoryDomainInvalid.
func normalizeDirectoryDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	if len(d) > 253 || !directoryDomainPattern.MatchString(d) {
		return "", ErrDirectoryDomainInvalid
	}
	return d, nil
}

// EntraDirectory is a domain and the directory it belongs to.
type EntraDirectory struct {
	Domain      string `json:"domain"`
	DirectoryID string `json:"directory_id"`
}

// DirectoryDomain is the domain the provider's directory was found by ("" when
// the GUID was entered).
func DirectoryDomain(ip *identityproviderdom.IdentityProvider) string {
	d, _ := ip.Metadata()[directoryDomainKey].(string)
	return d
}

// LookupEntraDirectory finds the directory a domain belongs to. It reads
// Microsoft's public document for the domain and changes nothing.
func (s *SSOService) LookupEntraDirectory(ctx context.Context, domain string) (*EntraDirectory, error) {
	d, err := normalizeDirectoryDomain(domain)
	if err != nil {
		return nil, err
	}
	id, err := s.oidcVerifier.EntraDirectoryID(ctx, d)
	switch {
	case err == nil && isEntraDirectoryID(id):
		return &EntraDirectory{Domain: d, DirectoryID: strings.ToLower(id)}, nil
	case err == nil, errors.Is(err, oidc.ErrNoEntraDirectory):
		return nil, ErrDirectoryNotFound
	default:
		s.logger.Warn("entra directory lookup failed", "domain", d, "error", err)
		return nil, ErrDirectoryUnreachable
	}
}

// CheckDirectoryDomain returns the normalized domain to keep with a directory
// id. An empty domain is fine: the GUID was entered. A domain that belongs to
// another directory is refused, so the owner never approves a wrong pair.
func (s *SSOService) CheckDirectoryDomain(ctx context.Context, provider, directoryID, domain string) (string, error) {
	if strings.TrimSpace(domain) == "" {
		return "", nil
	}
	if identityproviderdom.Provider(provider) != identityproviderdom.ProviderEntraID {
		return "", fmt.Errorf("%w: a directory domain is for Microsoft Entra ID only", identityproviderdom.ErrInvalidConfig)
	}
	found, err := s.LookupEntraDirectory(ctx, domain)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(found.DirectoryID, strings.TrimSpace(directoryID)) {
		return "", ErrDirectoryDomainMismatch
	}
	return found.Domain, nil
}

// withDirectoryDomain returns the provider metadata with the domain set, or
// without it when domain is empty; other fields stay.
func withDirectoryDomain(metadata map[string]any, domain string) map[string]any {
	out := make(map[string]any, len(metadata)+1)
	for k, v := range metadata {
		out[k] = v
	}
	delete(out, directoryDomainKey)
	if domain != "" {
		out[directoryDomainKey] = domain
	}
	return out
}
