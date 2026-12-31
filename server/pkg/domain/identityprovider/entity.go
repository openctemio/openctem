// Package identityprovider provides the domain model for tenant-scoped
// identity provider configurations (Entra ID, Okta, Google Workspace, etc.).
package identityprovider

import (
	"strings"
	"time"
)

// Provider represents a supported identity provider type.
type Provider string

const (
	ProviderEntraID         Provider = "entra_id"
	ProviderOkta            Provider = "okta"
	ProviderGoogleWorkspace Provider = "google_workspace"
)

// IsValid checks if the provider is supported.
func (p Provider) IsValid() bool {
	switch p {
	case ProviderEntraID, ProviderOkta, ProviderGoogleWorkspace:
		return true
	}
	return false
}

// Label is the provider's display name ("Google Workspace"), for text a
// person reads: change summaries, notifications, audit messages. An unknown
// provider has no label.
func (p Provider) Label() string {
	switch p {
	case ProviderEntraID:
		return "Microsoft Entra ID"
	case ProviderOkta:
		return "Okta"
	case ProviderGoogleWorkspace:
		return "Google Workspace"
	}
	return ""
}

// SignInName is the short name of the provider on the public sign-in page:
// the company people know. "" for an unknown provider and for SAML.
func (p Provider) SignInName() string {
	switch p {
	case ProviderEntraID:
		return "Microsoft"
	case ProviderOkta:
		return "Okta"
	case ProviderGoogleWorkspace:
		return "Google"
	}
	return ""
}

// AuthEndpoints returns the authorization and token URLs for the provider.
func (p Provider) AuthEndpoints(tenantIdentifier string) (authURL, tokenURL, userInfoURL string) {
	switch p {
	case ProviderEntraID:
		tid := tenantIdentifier
		if tid == "" {
			tid = "common"
		}
		base := "https://login.microsoftonline.com/" + tid + "/oauth2/v2.0"
		return base + "/authorize", base + "/token", "https://graph.microsoft.com/v1.0/me"
	case ProviderOkta:
		base := tenantIdentifier + "/oauth2/default/v1"
		return base + "/authorize", base + "/token", base + "/userinfo"
	case ProviderGoogleWorkspace:
		return "https://accounts.google.com/o/oauth2/v2/auth",
			"https://oauth2.googleapis.com/token",
			"https://www.googleapis.com/oauth2/v3/userinfo"
	}
	return "", "", ""
}

// JWKSURL returns the provider's JWKS (signing-key) endpoint used to verify
// id_token signatures, or "" when the provider has no OIDC id_token to verify.
// tenantIdentifier mirrors AuthEndpoints (e.g. the Azure directory id; "common"
// when unset).
func (p Provider) JWKSURL(tenantIdentifier string) string {
	switch p {
	case ProviderEntraID:
		tid := tenantIdentifier
		if tid == "" {
			tid = "common"
		}
		return "https://login.microsoftonline.com/" + tid + "/discovery/v2.0/keys"
	case ProviderGoogleWorkspace:
		return "https://www.googleapis.com/oauth2/v3/certs"
	case ProviderOkta:
		if tenantIdentifier == "" {
			return ""
		}
		return tenantIdentifier + "/oauth2/default/v1/keys"
	}
	return ""
}

// DefaultScopes are the scopes asked for when none are configured. Only
// Microsoft Entra ID gets Graph's User.Read (its user info comes from
// graph.microsoft.com/v1.0/me); Okta and Google refuse that scope with
// invalid_scope, so they get the standard OpenID Connect scopes only.
func DefaultScopes(p Provider) []string {
	if p == ProviderEntraID {
		return []string{"openid", "email", "profile", "User.Read"}
	}
	return []string{"openid", "email", "profile"}
}

// RequestScopes is the scope list sent to the provider: the stored scopes
// without Microsoft Graph scopes when the provider is not Entra ID. Providers
// created before DefaultScopes stored User.Read for every provider, and Okta
// and Google refuse the whole sign-in for it.
func RequestScopes(p Provider, scopes []string) []string {
	if p == ProviderEntraID {
		return scopes
	}
	out := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		if isGraphScope(sc) {
			continue
		}
		out = append(out, sc)
	}
	return out
}

// isGraphScope reports a Microsoft Graph permission scope (User.Read, or the
// full https://graph.microsoft.com/... form).
func isGraphScope(sc string) bool {
	l := strings.ToLower(strings.TrimSpace(sc))
	return l == "user.read" || strings.HasPrefix(l, "https://graph.microsoft.com/")
}

// IdentityProvider represents a tenant-scoped SSO configuration.
type IdentityProvider struct {
	id                    string
	tenantID              string
	provider              Provider
	displayName           string
	clientID              string
	clientSecretEncrypted string
	issuerURL             string
	tenantIdentifier      string
	scopes                []string
	allowedDomains        []string
	autoProvision         bool
	defaultRole           string
	isActive              bool
	activeChanged         bool // see ActiveChanged
	metadata              map[string]any
	createdAt             time.Time
	updatedAt             time.Time
	createdBy             string
	// secretExpiresOn is the day (UTC midnight) the client secret stops
	// working at the provider, as an administrator entered it; nil: unknown.
	secretExpiresOn *time.Time
}

// ClientSecretExpiresOn is the day the client secret expires (nil: unknown).
// It informs and warns; sign-in never depends on it.
func (ip *IdentityProvider) ClientSecretExpiresOn() *time.Time { return ip.secretExpiresOn }

// RestoreClientSecretExpiresOn sets the stored day while loading a row.
func (ip *IdentityProvider) RestoreClientSecretExpiresOn(day time.Time) { ip.secretExpiresOn = &day }

// SetClientSecretExpiresOn sets or clears the day the client secret expires.
func (ip *IdentityProvider) SetClientSecretExpiresOn(day *time.Time) {
	ip.secretExpiresOn = day
	ip.updatedAt = time.Now()
}

// New creates a new IdentityProvider.
func New(
	id, tenantID string,
	provider Provider,
	displayName, clientID, clientSecretEncrypted string,
) *IdentityProvider {
	now := time.Now()
	return &IdentityProvider{
		id:                    id,
		tenantID:              tenantID,
		provider:              provider,
		displayName:           displayName,
		clientID:              clientID,
		clientSecretEncrypted: clientSecretEncrypted,
		scopes:                DefaultScopes(provider),
		autoProvision:         true,
		defaultRole:           "viewer", // least privilege for SSO just-in-time members
		isActive:              true,
		metadata:              make(map[string]any),
		createdAt:             now,
		updatedAt:             now,
	}
}

// Reconstruct rebuilds an IdentityProvider from persistence.
func Reconstruct(
	id, tenantID string,
	provider Provider,
	displayName, clientID, clientSecretEncrypted string,
	issuerURL, tenantIdentifier string,
	scopes, allowedDomains []string,
	autoProvision bool,
	defaultRole string,
	isActive bool,
	metadata map[string]any,
	createdAt, updatedAt time.Time,
	createdBy string,
) *IdentityProvider {
	if metadata == nil {
		metadata = make(map[string]any)
	}
	if scopes == nil {
		scopes = DefaultScopes(provider)
	}
	return &IdentityProvider{
		id:                    id,
		tenantID:              tenantID,
		provider:              provider,
		displayName:           displayName,
		clientID:              clientID,
		clientSecretEncrypted: clientSecretEncrypted,
		issuerURL:             issuerURL,
		tenantIdentifier:      tenantIdentifier,
		scopes:                scopes,
		allowedDomains:        allowedDomains,
		autoProvision:         autoProvision,
		defaultRole:           defaultRole,
		isActive:              isActive,
		metadata:              metadata,
		createdAt:             createdAt,
		updatedAt:             updatedAt,
		createdBy:             createdBy,
	}
}

// Getters
func (ip *IdentityProvider) ID() string                    { return ip.id }
func (ip *IdentityProvider) TenantID() string              { return ip.tenantID }
func (ip *IdentityProvider) Provider() Provider            { return ip.provider }
func (ip *IdentityProvider) DisplayName() string           { return ip.displayName }
func (ip *IdentityProvider) ClientID() string              { return ip.clientID }
func (ip *IdentityProvider) ClientSecretEncrypted() string { return ip.clientSecretEncrypted }
func (ip *IdentityProvider) IssuerURL() string             { return ip.issuerURL }
func (ip *IdentityProvider) TenantIdentifier() string      { return ip.tenantIdentifier }
func (ip *IdentityProvider) Scopes() []string              { return ip.scopes }
func (ip *IdentityProvider) AllowedDomains() []string      { return ip.allowedDomains }
func (ip *IdentityProvider) AutoProvision() bool           { return ip.autoProvision }
func (ip *IdentityProvider) DefaultRole() string           { return ip.defaultRole }

// ActiveChanged reports whether SetActive changed the provider since it was read.
// Saving one that it did not change leaves it on or off as it is stored.
func (ip *IdentityProvider) ActiveChanged() bool { return ip.activeChanged }

// RestoreActive sets what is stored, without counting as a change.
func (ip *IdentityProvider) RestoreActive(active bool) { ip.isActive = active }

func (ip *IdentityProvider) IsActive() bool           { return ip.isActive }
func (ip *IdentityProvider) Metadata() map[string]any { return ip.metadata }
func (ip *IdentityProvider) CreatedAt() time.Time     { return ip.createdAt }
func (ip *IdentityProvider) UpdatedAt() time.Time     { return ip.updatedAt }
func (ip *IdentityProvider) CreatedBy() string        { return ip.createdBy }

// Setters
func (ip *IdentityProvider) SetDisplayName(name string) {
	ip.displayName = name
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetClientID(clientID string) {
	ip.clientID = clientID
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetClientSecretEncrypted(secret string) {
	ip.clientSecretEncrypted = secret
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetIssuerURL(url string) {
	ip.issuerURL = url
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetTenantIdentifier(tid string) {
	ip.tenantIdentifier = tid
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetScopes(scopes []string) {
	ip.scopes = scopes
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetAllowedDomains(domains []string) {
	ip.allowedDomains = domains
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetAutoProvision(auto bool) {
	ip.autoProvision = auto
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetDefaultRole(role string) {
	ip.defaultRole = role
	ip.updatedAt = time.Now()
}

// SetActive turns the provider on or off.
func (ip *IdentityProvider) SetActive(active bool) {
	ip.activeChanged = ip.activeChanged || active != ip.isActive
	ip.isActive = active
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetMetadata(metadata map[string]any) {
	ip.metadata = metadata
	ip.updatedAt = time.Now()
}

func (ip *IdentityProvider) SetCreatedBy(userID string) {
	ip.createdBy = userID
}

// IsDomainAllowed checks if an email domain is allowed.
// Returns true if no domain restrictions are configured.
func (ip *IdentityProvider) IsDomainAllowed(emailDomain string) bool {
	if len(ip.allowedDomains) == 0 {
		return true
	}
	for _, d := range ip.allowedDomains {
		if d == emailDomain {
			return true
		}
	}
	return false
}
