package auth

// Reading a sign-in provider whose address an organization entered itself
// (docs/specs/organization-provider-addresses.md).
//
// Threat model: the address comes from a person outside the operator's team.
// They may want the server to contact the operator's network, or to learn
// from the answer which names exist there. The client reaches public
// addresses only, whatever the operator opened for the platform's own work,
// and every failure has the same answer.

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// ErrProviderAddressUnreadable is the one answer for an address that could
// not be read, whatever failed. Never wrap the cause into it.
var ErrProviderAddressUnreadable = shared.NewDomainError("PROVIDER_ADDRESS_UNREADABLE",
	"This address could not be read. Check it. It must be reachable from the internet.", shared.ErrValidation)

const organizationProviderTimeout = 15 * time.Second

// OrganizationProviderReader reads the document of a provider an organization
// entered.
type OrganizationProviderReader struct {
	client *oidc.Client
	logger *logger.Logger
}

// NewOrganizationProviderReader returns a reader that reaches public addresses
// only.
func NewOrganizationProviderReader(log *logger.Logger) *OrganizationProviderReader {
	return &OrganizationProviderReader{
		client: oidc.NewClient(
			httpsec.PublicOnlyHTTPClient(organizationProviderTimeout, httpsec.ForClass(httpsec.ClassIdentity)),
			httpsec.CheckPublicURL),
		logger: log.With("service", "organization_provider"),
	}
}

// Read fetches the provider's document. Every failure is
// ErrProviderAddressUnreadable; the cause goes to the server's log.
func (r *OrganizationProviderReader) Read(ctx context.Context, issuer string) (*oidc.Discovery, error) {
	d, err := r.client.Discover(ctx, issuer)
	if err == nil {
		err = checkProviderDocument(d)
	}
	if err != nil {
		r.logger.Warn("organization's sign-in provider could not be read", "error", logger.SanitizeError(err))
		return nil, ErrProviderAddressUnreadable
	}
	return d, nil
}

// checkProviderDocument checks the addresses a provider names, before any of
// them is stored or contacted.
func checkProviderDocument(d *oidc.Discovery) error {
	for _, ep := range []struct{ name, url string }{
		{"authorization_endpoint", d.AuthorizationEndpoint},
		{"token_endpoint", d.TokenEndpoint},
		{"jwks_uri", d.JWKSURI},
	} {
		if err := httpsec.CheckPublicURL(ep.url); err != nil {
			return fmt.Errorf("%s: %w", ep.name, err)
		}
	}
	return nil
}
