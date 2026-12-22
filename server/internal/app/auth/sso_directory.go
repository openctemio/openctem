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
	return nil, errors.New("not built")
}

// CheckDirectoryDomain returns the normalized domain to keep with a directory id.
func (s *SSOService) CheckDirectoryDomain(ctx context.Context, provider, directoryID, domain string) (string, error) {
	return "", errors.New("not built")
}

var _ = []any{fmt.Sprint, oidc.EntraIssuer}
