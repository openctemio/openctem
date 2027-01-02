package auth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admission"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	"github.com/openctemio/openctem/server/pkg/domain/signupevent"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// SSO errors.
var (
	ErrSSOTenantNotFound      = errors.New("tenant not found")
	ErrSSONoActiveProviders   = errors.New("no active SSO providers for this tenant")
	ErrSSOProviderNotFound    = errors.New("SSO provider not configured for this tenant")
	ErrSSOProviderInactive    = errors.New("SSO provider is not active")
	ErrSSOInvalidState        = errors.New("invalid SSO state token")
	ErrSSOExchangeFailed      = errors.New("failed to exchange authorization code")
	ErrSSOUserInfoFailed      = errors.New("failed to get user info from SSO provider")
	ErrSSODomainNotAllowed    = errors.New("email domain not allowed for this SSO provider")
	ErrSSODecryptionFailed    = errors.New("failed to decrypt client secret")
	ErrSSOProviderUnsupported = errors.New("unsupported SSO provider type")
	ErrSSOInvalidRedirectURI  = errors.New("invalid redirect URI")
	ErrSSOInvalidDefaultRole  = errors.New("invalid default role")
	// ErrSSOSecretNeededForMove: a provider pointed at another issuer or
	// directory keeps no client secret; it is entered again.
	ErrSSOSecretNeededForMove = fmt.Errorf("%w: changing the issuer requires entering the client secret again", shared.ErrValidation)
	ErrSSONoEmail             = errors.New("SSO provider did not return an email address")
	ErrSSOInvalidIDToken      = errors.New("SSO id_token failed validation")
	// ErrSSONotFresh: a new sign-in at the provider was asked for and the
	// provider did not confirm one.
	ErrSSONotFresh = errors.New("the identity provider did not confirm a new sign-in")
	// ErrSSOLinkOtherAddress: a link without a confirmed new sign-in, for an
	// identity whose address is not the account's.
	ErrSSOLinkOtherAddress = errors.New("the identity's address is not the account's")
	// ErrSSOProviderMisconfigured: an organization's Entra ID provider names
	// no single directory (empty, common, organizations, consumers or a
	// domain name instead of the directory id). Such a provider would accept
	// accounts of any Microsoft directory, or could never match the token's
	// tid, so sign-in through it is refused until the directory id is set.
	ErrSSOProviderMisconfigured = errors.New("SSO provider is misconfigured")
	// ErrSSONotAMember is returned when a federated login resolves to a user who
	// is not a member of the target tenant and does not qualify for JIT
	// auto-provisioning (FIX 2). The caller surfaces a generic "contact your
	// admin" outcome.
	ErrSSONotAMember = errors.New("not a member of this organization")
	// ErrSSORegistrationDisabled is returned when the sign-up policy is
	// false and an SSO/social login would create a brand-new user (FIX 4).
	ErrSSORegistrationDisabled = errors.New("registration is disabled")
	// ErrAccountLinkRequiresVerification is the proof-before-link refusal: a
	// federated (SSO/OAuth) login whose email matches a PRE-EXISTING account is
	// never silently adopted. It is returned when a real password-backed local
	// account exists (Case 1 — the user must sign in with their existing password
	// first, then link the IdP from an authenticated session) AND when a claimable
	// passwordless account cannot prove ownership (Case 2 — unverified email or a
	// tenant domain that is not DNS-verified). Fail-closed: matching an email is
	// never, on its own, enough to bind a federated identity.
	ErrAccountLinkRequiresVerification = errors.New(
		"an account with this email already exists; sign in with your existing credentials first, then link this identity provider")
	// ErrSSODifferentMethod: the email belongs to an account that signs in
	// another way (another identity provider, or another subject at this one).
	// The person is told to use the method they signed up with.
	ErrSSODifferentMethod = errors.New("this email is registered with a different sign-in method")
	// ErrEmailUnverifiedAtIDP: the identity provider did not vouch for the
	// email address, so no account is matched or created on it.
	ErrEmailUnverifiedAtIDP = errors.New("the identity provider did not verify the email address")
	// ErrUseAdminConsole: a platform administrator signs in on the admin
	// console only. Raised after the provider authenticated the person.
	ErrUseAdminConsole = errors.New("platform administrators sign in on the admin console")
)

// ssoMaxRedirectURILength is the maximum length for redirect URIs.
const ssoMaxRedirectURILength = 2000

// tokenTypeBearer is the token_type of the session tokens SSO sign-in returns.
const tokenTypeBearer = "Bearer"

// SSOService handles per-tenant SSO authentication.
type SSOService struct {
	// drafts: the setups organizations test (sso_draft_test_signin.go).
	drafts  DraftTests
	leaving *LeavingGate // nil shows no page (SetLeavingGate)

	// signups records sign-up events for the platform console (optional).
	signups signupevent.Recorder
	// onSignIn runs after a sign-in created a session (signin_hook.go).
	onSignIn SignInHook
	// audit records each sign-in (auth.login), as the password sign-in does.
	audit            *auditapp.AuditService
	ipRepo           identityproviderdom.Repository
	tenantRepo       tenantdom.Repository
	userRepo         userdom.Repository
	sessionRepo      sessiondom.Repository
	refreshTokenRepo sessiondom.RefreshTokenRepository
	encryptor        crypto.Encryptor
	tokenGenerator   *jwt.Generator
	authConfig       config.AuthConfig
	logger           *logger.Logger
	breakGlassGate   BreakGlassGate
	// orgSignIns records every organization sign-on on the account
	// (managed_sign_in.go).
	orgSignIns OrganizationSignInStore
	httpClient *http.Client
	// refusalFloor is the shortest time to a refusal (sso_refusal.go).
	refusalFloor time.Duration
	// limits caps the number of connections (sso_connections). Nil: no cap.
	limits limits.Checker
	// oidcVerifier verifies id_tokens and logout tokens (pkg/oidc).
	oidcVerifier *oidc.Client
	// samlLookup finds an organization's usable SAML connection so it is
	// listed on the sign-in page (optional; nil: OIDC providers only).
	samlLookup SAMLConnectionLookup
	// tests holds the short-lived records of sign-in tests
	// (sso_test_signin.go).
	tests SAMLTestStore

	// For tenant membership creation
	tenantMemberRepo membershipReader
	admissions       admission.Store

	// domainVerifier is the SSO P1 verified-domain gate. When wired, it is the
	// PRIMARY JIT auto-provisioning gate (a DNS-proven domain). When nil, the
	// flow falls back to the P0 config-AllowedDomains gate so nothing breaks
	// pre-wiring. Fail-closed: an unverified/unknown domain never JIT-provisions.
	domainVerifier DomainVerifier

	// domainOwner answers which organization holds an email domain verified
	// for SSO (email-first sign-in, discovery.go). Nil: discovery always
	// answers "password".
	domainOwner DomainOwnerLookup
	// discoveryKey signs the opaque organization references discovery
	// returns (discovery.go).
	discoveryKey []byte

	// revocations records back-channel-logged-out sessions so their access
	// tokens (and live WebSocket connections) stop at once rather than at
	// expiry. nil = they expire naturally.
	revocations   SessionRevocationStore
	revocationTTL time.Duration

	// identities binds accounts to the IdP's (issuer, subject); logins find
	// the account by it first (federated_identity.go). Required: a login that
	// carries an identity is refused when it is not wired.
	identities useridentity.Repository
	// jitApprovals tells administrators about newcomers waiting for approval.
	jitApprovals JITApprovalNotifier

	// signIns records an owner's or admin's sign-in through the organization's
	// own IdP (the Require SSO precondition). Nil: not recorded.
	signIns SSOSignInRecorder

	// link is what linking an organization's sign-in to an existing account
	// needs (sso_link.go).
	link ssoLinkDeps

	// secretExpiry tells owners about expiring client secrets
	// (sso_secret_expiry.go).
	secretExpiry      ownerExpiryNotifier
	secretExpiryStore identityproviderdom.SecretExpiryStore

	// stateStore holds the single-use SSO state records (nil: in-process).
	stateStore   PKCEVerifierStore
	memStateOnce sync.Once
	memState     *MemoryPKCEStore
}

// SetIdentityRepo wires the federated identity store.
// SetAuditService wires the auth.login event for SSO and SAML sign-ins.
func (s *SSOService) SetAuditService(a *auditapp.AuditService) { s.audit = a }

func (s *SSOService) SetIdentityRepo(repo useridentity.Repository) {
	s.identities = repo
}

func (s *SSOService) accounts() federatedAccounts {
	return federatedAccounts{identities: s.identities, users: s.userRepo, logger: s.logger, source: useridentity.SourceSSO, domainOwner: s.domainOwner}
}

// SetSessionRevocationStore wires immediate revocation for sessions ended by
// an OIDC back-channel logout.
func (s *SSOService) SetSessionRevocationStore(store SessionRevocationStore, ttl time.Duration) {
	s.revocations = store
	s.revocationTTL = ttl
}

// TenantMemberCreator admits a person to an organization in one step and looks
// up existing membership (used to gate federated account binding).
type TenantMemberCreator interface {
	admission.Store
	membershipReader
}

type membershipReader interface {
	GetMembership(ctx context.Context, userID, tenantID shared.ID) (*tenantdom.Membership, error)
}

// DomainVerifier answers whether an email domain is DNS-verified for a tenant.
// It is the trust boundary that authorizes SSO JIT auto-provisioning: an IdP
// proves WHO a user is, a DNS-proven domain proves the tenant may CLAIM that
// domain's users.
type DomainVerifier interface {
	IsVerifiedDomain(ctx context.Context, tenantID, emailDomain string) (bool, error)
}

// NewSSOService creates a new SSOService.
func NewSSOService(
	ipRepo identityproviderdom.Repository,
	tenantRepo tenantdom.Repository,
	userRepo userdom.Repository,
	sessionRepo sessiondom.Repository,
	refreshTokenRepo sessiondom.RefreshTokenRepository,
	encryptor crypto.Encryptor,
	authCfg config.AuthConfig,
	log *logger.Logger,
) *SSOService {
	tokenGen := jwt.NewGenerator(jwt.TokenConfig{
		Secret:               authCfg.JWTSecret,
		Issuer:               authCfg.JWTIssuer,
		AccessTokenDuration:  authCfg.AccessTokenDuration,
		RefreshTokenDuration: authCfg.RefreshTokenDuration,
	})

	// SSRF: the SSO token-exchange, userinfo, and JWKS endpoints are
	// resolved from tenant-configured IdP records. SafeHTTPClient ensures the
	// dialer refuses to connect to loopback / RFC1918 / link-local / IPv6
	// private ranges at transport level, even if validateTenantIdentifier
	// (Okta whitelist) is bypassed by a future provider addition.
	httpClient := httpsec.SafeHTTPClient(30*time.Second, httpsec.ForClass(httpsec.ClassIdentity))

	return &SSOService{
		ipRepo:           ipRepo,
		tenantRepo:       tenantRepo,
		userRepo:         userRepo,
		sessionRepo:      sessionRepo,
		refreshTokenRepo: refreshTokenRepo,
		encryptor:        encryptor,
		tokenGenerator:   tokenGen,
		authConfig:       authCfg,
		logger:           log.With("service", "sso"),
		httpClient:       httpClient,
		oidcVerifier:     newOIDCClient(httpClient),
		tests:            newMemorySAMLTestStore(),
		refusalFloor:     refusalFloor,
	}
}

// SetTenantMemberRepo sets the tenant membership creator for auto-provisioning.
func (s *SSOService) SetTenantMemberRepo(repo TenantMemberCreator) {
	s.tenantMemberRepo, s.admissions = repo, repo
}

// SetDomainVerifier wires the verified-domain JIT gate (SSO P1). Nil-safe: when
// left unset, ensureTenantMembership falls back to the P0 AllowedDomains gate.
func (s *SSOService) SetDomainVerifier(v DomainVerifier) {
	s.domainVerifier = v
}

// SSOProviderInfo represents a public SSO provider for a tenant.
type SSOProviderInfo struct {
	ID          string `json:"id"`
	Provider    string `json:"provider"`
	DisplayName string `json:"display_name"`
}

// SAMLProviderName is the Provider value of a SAML connection in
// SSOProviderInfo. Its ID is the connection's address key, not an OIDC
// provider id: the sign-in page sends the browser to
// /api/v1/auth/saml/<ID>/login instead of the OIDC authorize call.
const SAMLProviderName = "saml"

// SAMLConnectionLookup answers whether a tenant has a SAML connection that can
// sign people in.
type SAMLConnectionLookup interface {
	// ActiveSAMLConnection returns the address key of the tenant's SAML
	// connection when it is enabled and complete (IdP entity id, SSO URL and
	// certificate set); ok is false otherwise.
	ActiveSAMLConnection(ctx context.Context, tenantID shared.ID) (pathKey string, ok bool, err error)
}

// SetSAMLLookup wires SAML into the sign-in provider list.
func (s *SSOService) SetSAMLLookup(l SAMLConnectionLookup) { s.samlLookup = l }

// activeSAML runs the SAML lookup; without one it answers none.
func (s *SSOService) activeSAML(ctx context.Context, tenantID shared.ID) (string, bool, error) {
	if s.samlLookup == nil {
		return "", false, nil
	}
	return s.samlLookup.ActiveSAMLConnection(ctx, tenantID)
}

// HasUsableSSOPath reports whether the tenant has at least one way for members
// to sign in via SSO: an active identity provider of its own or an enabled,
// complete SAML connection. It reuses the exact resolution the login page uses
// (GetProvidersForTenant), so "can enforce" matches "can actually sign in".
// Consumed by TenantService.UpdateSecuritySettings to gate enabling sso_enforced.
// The owner break-glass at the enforcement gate still prevents any permanent
// lock-out.
func (s *SSOService) HasUsableSSOPath(ctx context.Context, orgSlug string) (bool, error) {
	providers, err := s.GetProvidersForTenant(ctx, orgSlug)
	if err != nil {
		return false, err
	}
	return len(providers) > 0, nil
}

// GetProvidersForTenant returns active SSO providers for a tenant identified by slug.
//
// SECURITY (anti-enumeration): an unknown slug answers exactly like an
// organization without SSO, an empty list and no error, so the public
// providers endpoint does not tell whether an organization exists. The same
// provider query runs for an unknown slug (on a random id that matches
// nothing), so both answers cost the same.
func (s *SSOService) GetProvidersForTenant(ctx context.Context, orgSlug string) ([]SSOProviderInfo, error) {
	t, err := s.tenantRepo.GetBySlug(ctx, orgSlug)
	if err != nil {
		if _, lerr := s.ipRepo.ListActiveByTenant(ctx, shared.NewID().String()); lerr != nil {
			return nil, fmt.Errorf("list active providers: %w", lerr)
		}
		if _, _, lerr := s.activeSAML(ctx, shared.NewID()); lerr != nil {
			return nil, fmt.Errorf("look up saml connection: %w", lerr)
		}
		return []SSOProviderInfo{}, nil
	}

	providers, err := s.ipRepo.ListActiveByTenant(ctx, t.ID().String())
	if err != nil {
		return nil, fmt.Errorf("list active providers: %w", err)
	}

	result := make([]SSOProviderInfo, 0, len(providers))
	for _, p := range providers {
		// An Entra ID provider without a directory id cannot be used
		// (resolveProvider refuses it): no button.
		if p.Provider() == identityproviderdom.ProviderEntraID && !isEntraDirectoryID(p.TenantIdentifier()) {
			continue
		}
		result = append(result, SSOProviderInfo{
			ID:          p.ID(),
			Provider:    string(p.Provider()),
			DisplayName: p.DisplayName(),
		})
	}
	key, ok, err := s.activeSAML(ctx, t.ID())
	if err != nil {
		return nil, fmt.Errorf("look up saml connection: %w", err)
	}
	if ok {
		result = append(result, SSOProviderInfo{ID: key, Provider: SAMLProviderName})
	}
	return result, nil
}

// SSOAuthorizeInput is the input for generating an SSO authorization URL.
type SSOAuthorizeInput struct {
	OrgSlug     string
	Provider    string
	RedirectURI string // Frontend callback URL
	// ForceReauth asks the provider to authenticate the user again (step-up
	// re-authentication): prompt=login and max_age=0, and the callback
	// refuses an id_token whose auth_time is not fresh.
	ForceReauth bool
	Leaving     LeavingInput
}

// SSOAuthorizeResult is the result of generating an SSO authorization URL.
type SSOAuthorizeResult struct {
	AuthorizationURL string `json:"authorization_url"`
	State            string `json:"state"`
	// BrowserBinding is a one-time secret for the browser that started the
	// flow. The caller keeps it in an HttpOnly cookie and sends it back with
	// the callback; the API refuses a callback without it. Never log it.
	BrowserBinding string `json:"browser_binding"`
	// Leave is set, and everything else empty, when the person first has to
	// see where the browser goes. No sign-in has started then.
	Leave *LeavingPage `json:"leave,omitempty"`
	// Leaving is set when that page was shown: the caller keeps it in an
	// HttpOnly cookie and sends it back with the callback.
	Leaving string `json:"leaving,omitempty"`
}

// validateRedirectURI pins the caller-supplied redirect_uri to the configured
// exact-match allow-list (OAuth 2.1 / RFC 9700 open-redirect guard). Previously
// any syntactically valid http/https URL was accepted, so the SSO flow would
// return an authorization code to ANY host the IdP happened to have registered.
// Now the redirect_uri's ORIGIN (scheme+host+port) must match an allow-list
// entry exactly — no wildcard, no suffix match — and, when an entry pins a path
// prefix, the path must fall within it. Fail-closed: an empty allow-list rejects
// every URI.
func (s *SSOService) validateRedirectURI(uri string) error {
	if uri == "" {
		return fmt.Errorf("%w: empty", ErrSSOInvalidRedirectURI)
	}
	if len(uri) > ssoMaxRedirectURILength {
		return fmt.Errorf("%w: too long", ErrSSOInvalidRedirectURI)
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		return fmt.Errorf("%w: malformed URL", ErrSSOInvalidRedirectURI)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return fmt.Errorf("%w: must use http or https scheme", ErrSSOInvalidRedirectURI)
	}
	if parsed.Host == "" {
		return fmt.Errorf("%w: missing host", ErrSSOInvalidRedirectURI)
	}
	// Embedded credentials (user:pass@host) are a classic spoofing vector — the
	// real host can be pushed past a naive parser. Reject outright.
	if parsed.User != nil {
		return fmt.Errorf("%w: userinfo not allowed", ErrSSOInvalidRedirectURI)
	}
	for _, allowed := range s.authConfig.AllowedRedirectURIs {
		if redirectURIMatches(parsed, allowed) {
			return nil
		}
	}
	return fmt.Errorf("%w: not in allow-list", ErrSSOInvalidRedirectURI)
}

// redirectURIMatches reports whether parsed matches an allow-list entry. Scheme
// and host (incl. port) must be exactly equal (case-insensitive host). An entry
// with no path — or a bare "/" — authorizes any path on that exact origin; an
// entry with a path is an exact match or a strict single-segment path-prefix
// (entry ends in "/"), so path-traversal ("..") and extra "/segments" are
// rejected.
func redirectURIMatches(parsed *url.URL, allowed string) bool {
	a, err := url.Parse(strings.TrimSpace(allowed))
	if err != nil || a.Host == "" {
		return false
	}
	if !strings.EqualFold(parsed.Scheme, a.Scheme) || !strings.EqualFold(parsed.Host, a.Host) {
		return false
	}
	if a.Path == "" || a.Path == "/" {
		return true // origin-only entry: any path on this exact origin
	}
	if parsed.Path == a.Path {
		return true // exact path match
	}
	if strings.HasSuffix(a.Path, "/") && strings.HasPrefix(parsed.Path, a.Path) {
		rest := parsed.Path[len(a.Path):]
		return rest != "" && !strings.Contains(rest, "/") && !strings.Contains(rest, "..")
	}
	return false
}

// resolvedProvider is the effective SSO provider config for a tenant+provider,
// regardless of whether it came from the tenant's own DB record or the
// platform-wide env fallback. The client secret is already in plaintext (the
// DB path decrypts it; the env path carries it directly), so downstream code
// never decrypts again.
type resolvedProvider struct {
	id               string // the connection
	provider         identityproviderdom.Provider
	displayName      string
	clientID         string
	clientSecret     string
	tenantIdentifier string
	scopes           []string
	allowedDomains   []string
	autoProvision    bool
	defaultRole      string
	source           string // "tenant" or "saml" — for logging/telemetry
	// anyWorkspace admits any Google Workspace; only a test of a draft sets it.
	anyWorkspace bool
}

// isDomainAllowed mirrors IdentityProvider.IsDomainAllowed: empty allow-list
// means any domain is permitted.
func (r *resolvedProvider) isDomainAllowed(emailDomain string) bool {
	if len(r.allowedDomains) == 0 {
		return true
	}
	for _, d := range r.allowedDomains {
		if d == emailDomain {
			return true
		}
	}
	return false
}

// resolveProvider returns the tenant's own active provider config, or
// ErrSSOProviderNotFound when the tenant has none. There is no platform-wide
// fallback.
func (s *SSOService) resolveProvider(ctx context.Context, tenantID, orgSlug string, provider identityproviderdom.Provider) (*resolvedProvider, error) {
	ip, err := s.ipRepo.GetByTenantAndProvider(ctx, tenantID, provider)
	if err == nil {
		if !ip.IsActive() {
			// The answer is the one of an organization without it; the log says more.
			s.logger.Info("SSO refused: the provider is turned off", "provider_id", ip.ID(), "tenant_id", tenantID)
			return nil, ErrSSOProviderInactive
		}
		if ip.Provider() == identityproviderdom.ProviderEntraID && !isEntraDirectoryID(ip.TenantIdentifier()) {
			s.logger.Warn("entra_id SSO refused: the provider has no directory (tenant) id; set it in the admin console",
				"provider_id", ip.ID(), "tenant_id", tenantID)
			return nil, ErrSSOProviderMisconfigured
		}
		secret, derr := s.encryptor.DecryptString(ip.ClientSecretEncrypted())
		if derr != nil {
			s.logger.Error("SSO refused: the client secret cannot be read; enter it again in the admin console",
				"provider_id", ip.ID(), "tenant_id", tenantID, "error", derr)
			return nil, ErrSSODecryptionFailed
		}
		return &resolvedProvider{
			id:               ip.ID(),
			provider:         ip.Provider(),
			displayName:      ip.DisplayName(),
			clientID:         ip.ClientID(),
			clientSecret:     secret,
			tenantIdentifier: ip.TenantIdentifier(),
			scopes:           withOpenIDScope(identityproviderdom.RequestScopes(ip.Provider(), ip.Scopes())),
			allowedDomains:   ip.AllowedDomains(),
			autoProvision:    ip.AutoProvision(),
			defaultRole:      ip.DefaultRole(),
			source:           "tenant",
		}, nil
	}
	if !errors.Is(err, identityproviderdom.ErrNotFound) {
		return nil, fmt.Errorf("get provider: %w", err)
	}

	return nil, ErrSSOProviderNotFound
}

// newOIDCClient is the token verifier for sign-in and logout tokens: the
// shared core (pkg/oidc) over the SSRF-safe client, with every URL checked
// by httpsec.CheckDestination before it is dialed.
func newOIDCClient(httpClient *http.Client) *oidc.Client {
	return oidc.NewClient(httpClient, func(raw string) error {
		_, err := httpsec.CheckDestinationOnSave(raw, httpsec.ForClass(httpsec.ClassIdentity))
		return err
	})
}

// GenerateAuthorizeURL builds the OAuth authorization URL for a tenant's SSO provider.
func (s *SSOService) GenerateAuthorizeURL(ctx context.Context, input SSOAuthorizeInput) (*SSOAuthorizeResult, error) {
	// SECURITY: Validate redirect URI against the exact-match allow-list to
	// prevent open redirect attacks (OAuth 2.1 / RFC 9700).
	if err := s.validateRedirectURI(input.RedirectURI); err != nil {
		return nil, err
	}

	t, err := s.tenantRepo.GetBySlug(ctx, input.OrgSlug)
	if err != nil {
		return nil, ErrSSOTenantNotFound
	}

	provider := identityproviderdom.Provider(input.Provider)
	rp, err := s.resolveProvider(ctx, t.ID().String(), input.OrgSlug, provider)
	if err != nil {
		return nil, err
	}

	return s.authorizeWith(ctx, t, rp, input)
}

// authorizeWith starts the sign-in through rp, unless the page before an
// address the organization entered has to be shown first.
func (s *SSOService) authorizeWith(ctx context.Context, t *tenantdom.Tenant, rp *resolvedProvider, input SSOAuthorizeInput) (*SSOAuthorizeResult, error) {
	leaving, err := s.leaving.decide(ctx, oidcLeavingConnection(t, rp), input.Leaving)
	if err != nil {
		return nil, err
	}
	if leaving.page != nil {
		return &SSOAuthorizeResult{Leave: leaving.page}, nil
	}

	// Create the server-side single-use state record (nonce, PKCE verifier,
	// browser binding hash) and its opaque handle — see generateState.
	state, nonce, codeChallenge, binding, err := s.generateState(ctx, input.OrgSlug, input.Provider, input.RedirectURI, input.ForceReauth)
	if err != nil {
		return nil, fmt.Errorf("generate state: %w", err)
	}

	authURL, err := providerAuthorizationURL(rp, input.RedirectURI, state, nonce, codeChallenge, input.ForceReauth)
	if err != nil {
		return nil, err
	}
	return &SSOAuthorizeResult{AuthorizationURL: authURL, State: state, BrowserBinding: binding, Leaving: leaving.shown}, nil
}

// providerAuthorizationURL is the provider's authorization request, the same
// for a sign-in and for a sign-in test (sso_test_signin.go).
func providerAuthorizationURL(rp *resolvedProvider, redirectURI, state, nonce, codeChallenge string, forceReauth bool) (string, error) {
	authURL, _, _ := rp.provider.AuthEndpoints(rp.tenantIdentifier)
	if authURL == "" {
		return "", ErrSSOProviderUnsupported
	}

	params := url.Values{}
	params.Set("client_id", rp.clientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("state", state)
	params.Set("response_type", "code")
	params.Set("nonce", nonce) // ID token replay prevention

	// PKCE (RFC 7636, S256). All supported OIDC providers (Entra ID, Okta,
	// Google Workspace) accept S256, so this is unconditional — it defends the
	// authorization code against interception even beyond the confidential
	// client_secret already used at token exchange.
	params.Set("code_challenge", codeChallenge)
	params.Set("code_challenge_method", "S256")

	if len(rp.scopes) > 0 {
		params.Set("scope", strings.Join(rp.scopes, " "))
	}

	// Provider-specific parameters
	switch rp.provider {
	case identityproviderdom.ProviderEntraID:
		params.Set("response_mode", "query")
	case identityproviderdom.ProviderGoogleWorkspace:
		params.Set("access_type", "offline")
		params.Set("prompt", "select_account")
		// Restrict to org domain
		if len(rp.allowedDomains) > 0 {
			params.Set("hd", rp.allowedDomains[0])
		}
	}
	if forceReauth {
		// OIDC Core 3.1.2.1: max_age=0 makes the provider authenticate the
		// user again and return auth_time. Google documents neither max_age
		// nor prompt=login: it returns auth_time, when the app may have it,
		// to a request that names it in the claims parameter.
		params.Set("max_age", "0")
		if rp.provider == identityproviderdom.ProviderGoogleWorkspace {
			params.Set("claims", `{"id_token":{"auth_time":{"essential":true}}}`)
		} else {
			params.Set("prompt", "login")
		}
	}

	return authURL + "?" + params.Encode(), nil
}

// SSOCallbackInput is the input for handling an SSO callback.
type SSOCallbackInput struct {
	Provider    string
	Code        string
	State       string
	RedirectURI string
	// BrowserBinding is the secret returned by the authorize call to the
	// browser that started this flow.
	BrowserBinding string
	// Leaving is what the authorize call returned as leaving, if anything.
	Leaving string
}

// SSOCallbackResult is the result of a successful SSO callback.
type SSOCallbackResult struct {
	AccessToken  string        `json:"access_token"`
	RefreshToken string        `json:"refresh_token"`
	ExpiresIn    int64         `json:"expires_in"`
	TokenType    string        `json:"token_type"`
	User         *userdom.User `json:"user"`
	TenantID     string        `json:"tenant_id"`
	TenantSlug   string        `json:"tenant_slug"`
	// Left is the browser's new list of addresses that need no page, or "".
	Left string `json:"left,omitempty"`
}

// HandleCallback handles the SSO OAuth callback.
func (s *SSOService) HandleCallback(ctx context.Context, input SSOCallbackInput) (*SSOCallbackResult, error) {
	// Validate state and extract org slug + nonce + PKCE verifier
	st, err := s.consumeState(ctx, input.State, input.BrowserBinding)
	if err != nil {
		return nil, ErrSSOInvalidState
	}
	orgSlug, stateProvider := st.org, st.provider

	if stateProvider != input.Provider {
		return nil, ErrSSOInvalidState
	}
	// PKCE: the authorize step always sent a code_challenge, so a verifier MUST
	// be present. A missing verifier means the state was tampered with or forged
	// (or predates PKCE) — fail closed rather than downgrade to a non-PKCE
	// exchange.
	if st.codeVerifier == "" {
		s.logger.Warn("SSO callback refused: missing PKCE verifier in state", "provider", input.Provider)
		return nil, ErrSSOInvalidState
	}

	// A link round trip (sso_link.go) finishes only at the link callback of
	// the account that started it, never as a sign-in.
	// If the store cannot say whether it is one, refuse (fail closed).
	linkRec, linkErr := s.takeLinkRecord(ctx, input.State)
	if linkErr != nil {
		s.logger.Warn("SSO callback refused: the link record could not be read", "provider", input.Provider)
		return nil, ErrSSOInvalidState
	}
	if linkRec != nil {
		s.logger.Warn("SSO callback refused: the state belongs to an identity link", "provider", input.Provider)
		return nil, ErrSSOInvalidState
	}

	got, err := s.redeemFederatedIdentity(ctx, st, input.Provider, input.Code, input.RedirectURI)
	if err != nil {
		return nil, err
	}
	t, rp, userInfo, claims := got.tenant, got.rp, got.info, got.claims
	if err := s.requireStillOn(ctx, t, rp); err != nil {
		return nil, err
	}
	verified := time.Now()

	// A session must be tied to a real membership in THIS tenant. Existing
	// members are unaffected; anybody else is admitted only by just-in-time
	// provisioning, otherwise the login is refused (fail-closed). The account,
	// the link and the membership are decided first and then written together
	// (federated_admission.go).
	u, err := s.admit(ctx, func(bool) (*userdom.User, pendingAdmission, error) {
		return s.decideOIDC(ctx, t, userInfo, rp)
	})
	if err != nil {
		return nil, s.refuseSignIn(ctx, t, verified, err)
	}
	if err := s.recordOrganizationSignIn(ctx, u, t); err != nil {
		return nil, err
	}

	// Create session (federated OIDC → stamped 'sso', issued by this tenant's
	// IdP: exempt from THIS tenant's SSO enforcement and 2FA requirement only).
	// Capture the IdP session binding from the verified id_token so
	// an OIDC Back-Channel Logout can later revoke this exact session. issuer/sid/
	// sub come ONLY from the signature-verified id_token, never the userinfo body.
	connection, err := shared.IDFromString(rp.id)
	if err != nil {
		return nil, fmt.Errorf("parse sign-in connection: %w", err)
	}
	fed := federatedBinding{issuer: claims.Issuer, sid: claims.SID, sub: claims.Subject, mfa: oidcMFAEvidence(claims), connection: connection}
	if claims.AuthTime != nil {
		fed.authTime = claims.AuthTime.Time
	}
	sessionResult, err := s.createSession(ctx, u, sessiondom.AuthMethodSSO, t.ID(), fed)
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}

	s.logger.Info("SSO login successful",
		"user_id", u.ID().String(),
		"email", u.Email(),
		"provider", input.Provider,
		"tenant_id", t.ID().String(),
		"org_slug", orgSlug,
	)

	return &SSOCallbackResult{
		AccessToken:  sessionResult.AccessToken,
		RefreshToken: sessionResult.RefreshToken,
		ExpiresIn:    int64(s.authConfig.AccessTokenDuration.Seconds()),
		TokenType:    tokenTypeBearer,
		User:         u,
		TenantID:     t.ID().String(),
		TenantSlug:   t.Slug(),
		Left:         s.leaving.leftAfter(oidcLeavingConnection(t, rp), input.Leaving),
	}, nil
}

// requireStillOn reads the connection again right before anything is written for
// the person who came through it: it may have been turned off or replaced while they
// were at the provider.
func (s *SSOService) requireStillOn(ctx context.Context, t *tenantdom.Tenant, rp *resolvedProvider) error {
	ip, err := s.ipRepo.GetByTenantAndProvider(ctx, t.ID().String(), rp.provider)
	if errors.Is(err, identityproviderdom.ErrNotFound) || (err == nil && (ip.ID() != rp.id || !ip.IsActive())) {
		s.logger.Warn("SSO sign-in refused: the connection was turned off meanwhile", "provider_id", rp.id, "tenant_id", t.ID().String())
		return ErrSSOProviderInactive
	}
	if err != nil {
		return fmt.Errorf("read sign-in connection again: %w", err)
	}
	return nil
}

// redeemedIdentity is a verified identity from an OIDC callback: the
// organization, its provider, the identity and the verified id_token claims.
type redeemedIdentity struct {
	tenant *tenantdom.Tenant
	rp     *resolvedProvider
	info   *SSOUserInfo
	claims *oidc.Claims
	// fresh: a new authentication was asked for and the provider confirmed it.
	fresh bool
}

// redeemFederatedIdentity is the identity half of an OIDC callback, shared by
// the sign-in (HandleCallback) and the identity link (sso_link.go): it
// redeems the code with the state's PKCE verifier, verifies the id_token
// (signature, issuer, audience, nonce, and auth_time when the state asked
// for a fresh authentication), applies the organization's domain rules, and
// returns the verified identity. Nothing is read from or written to accounts.
func (s *SSOService) redeemFederatedIdentity(ctx context.Context, st ssoState, providerName, code, redirectURI string) (*redeemedIdentity, error) {
	// The code is redeemed only for the redirect_uri it was issued to (sign-in
	// and link alike). The identity provider checks this too; checking it here
	// keeps a callback from steering the exchange to another allowed address.
	if st.redirectURI == "" || st.redirectURI != redirectURI {
		s.logger.Warn("SSO redemption refused: redirect_uri differs from the authorize request", "provider", providerName)
		return nil, ErrSSOInvalidState
	}
	// Look up tenant
	t, err := s.tenantRepo.GetBySlug(ctx, st.org)
	if err != nil {
		return nil, ErrSSOTenantNotFound
	}

	// Look up provider config (tenant's own, or the platform env fallback)
	provider := identityproviderdom.Provider(providerName)
	rp, err := s.resolveProvider(ctx, t.ID().String(), st.org, provider)
	if err != nil {
		return nil, err
	}
	return s.redeemWithProvider(ctx, t, rp, st, code, redirectURI)
}

// federatedRefusal is a refused redemption. Its text is only the sentinel's, so
// an answer can never carry what the provider or a lower layer said; the cause
// stays reachable for the test result.
type federatedRefusal struct{ is, cause error }

func (e *federatedRefusal) Error() string   { return e.is.Error() }
func (e *federatedRefusal) Unwrap() []error { return []error{e.is, e.cause} }

// redeemWithProvider is redeemFederatedIdentity for a resolved provider: the
// saved one, or the values under test (sso_test_signin.go).
func (s *SSOService) redeemWithProvider(ctx context.Context, t *tenantdom.Tenant, rp *resolvedProvider, st ssoState, code, redirectURI string) (*redeemedIdentity, error) {
	providerName := string(rp.provider)

	// Exchange code for tokens (includes the PKCE code_verifier, RFC 7636)
	_, tokenURL, _ := rp.provider.AuthEndpoints(rp.tenantIdentifier)
	tokens, err := s.exchangeCode(ctx, rp.clientID, rp.clientSecret, code, redirectURI, tokenURL, st.codeVerifier)
	if err != nil {
		s.logger.Error("SSO code exchange failed", "provider", providerName, "error", err)
		return nil, &federatedRefusal{is: ErrSSOExchangeFailed, cause: err}
	}

	// Every provider must return an id_token, and it is verified (signature,
	// nonce, audience, issuer) before any identity is taken from the flow. A
	// login without one is refused: the federated identity (issuer, subject)
	// that binds the account to this IdP, and the session binding used by
	// back-channel logout, come only from the verified id_token.
	var maxAuthAge time.Duration
	if st.reauth {
		maxAuthAge = freshAuthMaxAge
	}
	claims, err := s.verifyIDToken(ctx, rp, tokens.IDToken, st.nonce, maxAuthAge)
	fresh := st.reauth && err == nil
	if errors.Is(err, oidc.ErrNotFresh) && !st.linkStartedAt.IsZero() && rp.provider == identityproviderdom.ProviderGoogleWorkspace {
		// Google confirms no new sign-in on request. A link (only) goes on
		// without one: the caller then compares the addresses.
		if claims, err = s.verifyIDToken(ctx, rp, tokens.IDToken, st.nonce, 0); err == nil &&
			claims.IssuedAt.Before(st.linkStartedAt.Add(-linkClockSkew)) {
			err = oidc.ErrNotFresh
		}
	}
	if err != nil {
		s.logger.Warn("SSO id_token validation failed",
			"provider", providerName, "source", rp.source, "error", err)
		if errors.Is(err, oidc.ErrNotFresh) {
			return nil, &federatedRefusal{is: ErrSSONotFresh, cause: &federatedRefusal{is: ErrSSOInvalidIDToken, cause: err}}
		}
		return nil, &federatedRefusal{is: ErrSSOInvalidIDToken, cause: err}
	}

	// SECURITY: a Google Workspace login must come from an account of the
	// organization's Workspace. Only the verified id_token "hd" claim proves
	// that; the "hd" authorize parameter is a UI hint, and a consumer Google
	// account registered with a company address still passes email_verified.
	if rp.provider == identityproviderdom.ProviderGoogleWorkspace {
		reason := ""
		if !rp.anyWorkspace || strings.TrimSpace(claims.HD) == "" {
			reason = s.googleWorkspaceDomainRefusal(ctx, t, rp, claims.HD)
		}
		if reason != "" {
			s.logger.Warn("google_workspace SSO refused", "reason", reason,
				"tenant_id", t.ID().String(), "subject", claims.Subject)
			return nil, ErrSSODomainNotAllowed
		}
	}

	var userInfo *SSOUserInfo
	if rp.provider == identityproviderdom.ProviderEntraID {
		// SECURITY (FIX 3, nOAuth): for Entra ID, identity comes ONLY from the
		// signature-verified id_token — never the mutable Microsoft Graph /me
		// `mail`. A rogue directory on a multi-tenant authority can set a user's
		// `mail` to a victim's address without owning the domain, so we require
		// `xms_edov == true` (email domain owner-verified) and take the email +
		// immutable (issuer, subject) from the token (verifyIDToken refused a
		// login without one).
		info, cerr := entraUserInfoFromClaims(claims)
		if cerr != nil {
			s.logger.Warn("entra_id SSO refused", "reason", cerr.Error(),
				"source", rp.source, "tid", claims.TID, "subject", claims.Subject)
			if errors.Is(cerr, ErrEmailUnverifiedAtIDP) {
				return nil, ErrEmailUnverifiedAtIDP
			}
			return nil, &federatedRefusal{is: ErrSSOInvalidIDToken, cause: cerr}
		}
		userInfo = info
	} else {
		// Other providers (Okta, Google) go through the OIDC userinfo endpoint,
		// which emits the standard email_verified claim enforced in the parsers.
		_, _, userInfoURL := rp.provider.AuthEndpoints(rp.tenantIdentifier)
		userInfo, err = s.getUserInfo(ctx, rp.provider, tokens.AccessToken, userInfoURL)
		if err != nil {
			s.logger.Error("SSO user info failed", "provider", providerName, "error", err)
			if errors.Is(err, ErrEmailUnverifiedAtIDP) {
				return nil, ErrEmailUnverifiedAtIDP
			}
			return nil, ErrSSOUserInfoFailed
		}
		// The profile answer describes a person only when it names the subject
		// of the verified id_token.
		if userInfo.Subject == "" || userInfo.Subject != claims.Subject {
			s.logger.Error("SSO user info failed", "provider", providerName, "error", "sub does not match the id_token")
			return nil, ErrSSOUserInfoFailed
		}
		// The account binding comes from the signature-verified, JWKS-pinned
		// id_token (not the userinfo body), so it is authoritative for
		// distinguishing IdPs.
		userInfo.Issuer = canonicalIssuer(claims.Issuer)
		userInfo.Subject = claims.Subject
	}

	// One spelling of the address (users.email is unique on lower(email)).
	userInfo.Email = userdom.NormalizeEmail(userInfo.Email)

	// SECURITY: Require email from SSO provider
	if userInfo.Email == "" {
		return nil, ErrSSONoEmail
	}

	// Validate email domain restriction
	parts := strings.SplitN(userInfo.Email, "@", 2)
	if len(parts) == 2 && !rp.isDomainAllowed(parts[1]) {
		return nil, ErrSSODomainNotAllowed
	}
	return &redeemedIdentity{tenant: t, rp: rp, info: userInfo, claims: claims, fresh: fresh}, nil
}

// decideMembership enforces that a federated login lands on a real membership
// in the target tenant, and adds the one to create to p. Existing members pass
// through untouched. A non-member is auto-provisioned (JIT) only when
// jitProvisioningAllowed says so; otherwise the login is refused with
// ErrSSONotAMember (fail-closed). Callers must have a non-nil tenantMemberRepo.
func (s *SSOService) decideMembership(ctx context.Context, u *userdom.User, t *tenantdom.Tenant, rp *resolvedProvider,
	email string, p *pendingAdmission) error {
	// Already a member? Nothing to do (existing members are unaffected).
	// A removed person is not admitted again by signing in: an invitation, an
	// administrator or directory synchronization brings them back. A
	// membership that cannot be read admits nobody.
	m, err := s.tenantMemberRepo.GetMembership(ctx, u.ID(), t.ID())
	if err != nil && !shared.IsNotFound(err) {
		return fmt.Errorf("look up membership: %w", err)
	}
	if m != nil && m.IsOffboarded() {
		s.logger.Warn("SSO login refused: the person was removed from the organization",
			"user_id", u.ID().String(), "tenant_id", t.ID().String(), "source", rp.source)
		return ErrSSONotAMember
	}
	if err == nil && m != nil {
		if m.AwaitsApproval() {
			return ErrSSOAwaitingApproval
		}
		return nil
	}

	if !s.jitProvisioningAllowed(ctx, t, rp, email) {
		s.logger.Warn("SSO login refused: not a member and JIT provisioning not permitted",
			"user_id", u.ID().String(), "tenant_id", t.ID().String(),
			"source", rp.source, "auto_provision", rp.autoProvision)
		return ErrSSONotAMember
	}
	return s.addMembership(ctx, u, t, email, rp.defaultRole, p)
}

// addMembership adds the membership of a person just-in-time provisioning
// admits. When the organization approves newcomers it is stored held, and the
// sign-in is answered with ErrSSOAwaitingApproval.
func (s *SSOService) addMembership(ctx context.Context, u *userdom.User, t *tenantdom.Tenant, email, defaultRole string,
	p *pendingAdmission) error {
	membership, err := tenantdom.NewMembership(u.ID(), t.ID(), s.jitRoleFor(ctx, t, email, defaultRole), nil)
	if err != nil {
		return fmt.Errorf("build membership: %w", err)
	}
	held, err := holdIfApprovalRequired(t, membership)
	if err != nil {
		return err
	}
	p.Membership = membership
	if held {
		p.answer = ErrSSOAwaitingApproval
	}
	p.after(func() {
		s.logger.Info("SSO auto-provisioned tenant membership",
			"user_id", u.ID().String(), "tenant_id", t.ID().String(), "role", membership.Role().String(), "held", held)
		if held {
			s.notifyAwaitingApproval(ctx, t, email)
		}
	})
	return nil
}

// googleWorkspaceDomainRefusal decides whether a Google id_token's hosted
// domain (the "hd" claim) may sign in to the organization. It returns "" when
// it may, otherwise the reason it may not (for the log). Fail-closed:
//   - no "hd" claim: a consumer Google account, never admitted;
//   - the provider narrows domains (AllowedDomains): "hd" must be on that list;
//   - otherwise "hd" must be DNS-verified for this organization (no verifier
//     wired or a lookup error refuses).
func (s *SSOService) googleWorkspaceDomainRefusal(ctx context.Context, t *tenantdom.Tenant, rp *resolvedProvider, hd string) string {
	hd = strings.ToLower(strings.TrimSpace(hd))
	if hd == "" {
		return "id_token has no hd claim (not a Google Workspace account)"
	}
	if len(rp.allowedDomains) > 0 {
		for _, d := range rp.allowedDomains {
			if strings.EqualFold(strings.TrimSpace(d), hd) {
				return ""
			}
		}
		return "hd claim is not one of the provider's allowed domains"
	}
	if s.domainVerifier == nil {
		return "no verified-domain checker wired (fail-closed)"
	}
	verified, err := s.domainVerifier.IsVerifiedDomain(ctx, t.ID().String(), hd)
	if err != nil {
		return "verified-domain lookup failed (fail-closed)"
	}
	if !verified {
		return "hd claim is not a verified domain of the organization"
	}
	return ""
}

// jitMembershipRole is the membership role of a user admitted by SSO
// just-in-time provisioning: the organization's configured default when it is
// one of tenant.JITRoles, otherwise viewer (least privilege). Owner is never
// granted by SSO.
//
// Admin is never granted this way (owner decision B18), including for
// providers stored before the rule or SSO_ENTRA_DEFAULT_ROLE=admin: such a
// configuration provisions viewers.
func jitMembershipRole(configured string) tenantdom.Role {
	if r, _ := tenantdom.ParseRole(strings.ToLower(strings.TrimSpace(configured))); tenantdom.IsJITRole(r.String()) {
		return r
	}
	return tenantdom.RoleViewer
}

// jitProvisioningAllowed decides whether SSO may admit someone who is not yet a
// member (and, for a first login, create their account): "for an organization,
// SSO decides whether a user is admitted". Fail-closed at every
// branch. All of the following must hold:
//   - the organization's SSO provider opts in to auto-provisioning;
//   - the email's domain is DNS-verified for the organization (the verified
//     domains a platform administrator set up); no verifier wired, a lookup
//     error, or an unverified domain refuses;
//   - when the provider narrows domains (AllowedDomains), the domain is on it;
//   - the organization's own Security.AllowedDomains admits the email.
func (s *SSOService) jitProvisioningAllowed(ctx context.Context, t *tenantdom.Tenant, rp *resolvedProvider, email string) bool {
	if t == nil || rp == nil || !rp.autoProvision {
		return false
	}
	emailDomain := ""
	if at := strings.LastIndex(email, "@"); at >= 0 {
		emailDomain = strings.ToLower(strings.TrimSpace(email[at+1:]))
	}
	if emailDomain == "" {
		return false
	}
	if s.domainVerifier == nil {
		s.logger.Warn("SSO JIT refused: no verified-domain checker wired (fail-closed)",
			"tenant_id", t.ID().String())
		return false
	}
	verified, err := s.domainVerifier.IsVerifiedDomain(ctx, t.ID().String(), emailDomain)
	if err != nil {
		s.logger.Warn("verified-domain check failed; refusing JIT (fail-closed)",
			"tenant_id", t.ID().String(), "error", err)
		return false
	}
	if !verified {
		return false
	}
	// Per-domain JIT (RFC-058): a domain may admit its people without
	// provisioning newcomers.
	if on, _ := s.domainJIT(ctx, t, emailDomain); !on {
		return false
	}
	if len(rp.allowedDomains) > 0 && !rp.isDomainAllowed(emailDomain) {
		return false
	}
	return t.TypedSettings().Security.EmailDomainAllowed(email)
}

// DomainJITPolicy is the per-domain just-in-time provisioning a domain
// verifier may offer (domainverify.Service.DomainJITPolicy).
type DomainJITPolicy interface {
	DomainJITPolicy(ctx context.Context, tenantID, emailDomain string) (enabled bool, role string, err error)
}

// domainJIT returns whether the domain provisions newcomers and their role
// ("" = the provider default). A verifier without per-domain settings keeps
// the provider default behavior; a lookup error refuses (fail closed).
func (s *SSOService) domainJIT(ctx context.Context, t *tenantdom.Tenant, emailDomain string) (bool, string) {
	p, ok := s.domainVerifier.(DomainJITPolicy)
	if !ok {
		return true, ""
	}
	on, role, err := p.DomainJITPolicy(ctx, t.ID().String(), emailDomain)
	if err != nil {
		s.logger.Warn("per-domain JIT lookup failed; refusing JIT (fail-closed)", "tenant_id", t.ID().String(), "error", err)
		return false, ""
	}
	return on, role
}

// jitRoleFor is the role a newcomer admitted on email's domain gets: the
// domain's own JIT role when set, otherwise the provider default.
func (s *SSOService) jitRoleFor(ctx context.Context, t *tenantdom.Tenant, email, providerDefault string) tenantdom.Role {
	if at := strings.LastIndex(email, "@"); at >= 0 {
		if _, role := s.domainJIT(ctx, t, strings.ToLower(email[at+1:])); role != "" {
			return jitMembershipRole(role)
		}
	}
	return jitMembershipRole(providerDefault)
}

// verifyIDToken validates the provider's id_token against its JWKS, the flow
// nonce, our client_id (audience), and a provider-specific issuer check.
//
// The id_token is required for every provider: a provider without signing
// keys, or a token response without an id_token (a provider configured
// without the "openid" scope), is an error. Returns the verified claims so the
// caller can bind the account to the IdP identity (issuer/subject) and, for
// Entra, read the domain-verified email. The returned claims are never nil
// when the error is nil.
func (s *SSOService) verifyIDToken(ctx context.Context, rp *resolvedProvider, idToken, nonce string, maxAuthAge time.Duration) (*oidc.Claims, error) {
	jwksURL := rp.provider.JWKSURL(rp.tenantIdentifier)
	if jwksURL == "" {
		return nil, fmt.Errorf("%s provider has no id_token signing keys (is the organization URL configured?)", rp.provider)
	}
	if strings.TrimSpace(idToken) == "" {
		return nil, errors.New(`token response carried no id_token: the provider must grant the "openid" scope`)
	}

	exp := oidc.Expectations{
		JWKSURI:    jwksURL,
		ClientID:   rp.clientID,
		Nonce:      nonce,
		MaxAuthAge: maxAuthAge,
	}
	switch rp.provider {
	case identityproviderdom.ProviderEntraID:
		exp.IssuerRule = oidc.EntraIssuer(rp.tenantIdentifier)
	case identityproviderdom.ProviderOkta:
		exp.IssuerRule = oidc.OktaIssuer(rp.tenantIdentifier)
	case identityproviderdom.ProviderGoogleWorkspace:
		exp.IssuerRule = oidc.GoogleIssuer
	default:
		// No issuer rule: VerifyIDToken refuses incomplete expectations.
	}

	claims, err := s.oidcVerifier.VerifyIDToken(ctx, idToken, exp)
	if err != nil {
		return nil, err
	}
	return claims, nil
}

// entraUserInfoFromClaims maps a signature-verified Entra id_token to SSOUserInfo,
// enforcing the nOAuth email-verification gate (mirrors oauth.go's Path A). The
// email is trusted ONLY when `xms_edov == true`; identity is keyed on the
// immutable (issuer, subject). It is a pure function to keep the security-critical
// gate unit-testable (the signature/issuer/audience checks live in pkg/oidc).
func entraUserInfoFromClaims(claims *oidc.Claims) (*SSOUserInfo, error) {
	if !bool(claims.XMSEdov) {
		return nil, fmt.Errorf("entra id_token email not domain-owner-verified (xms_edov absent or false): %w", ErrEmailUnverifiedAtIDP)
	}
	if strings.TrimSpace(claims.Email) == "" {
		return nil, fmt.Errorf("entra id_token has no email claim: %w", ErrSSONoEmail)
	}
	subject, legacy := entraSubject(claims)
	return &SSOUserInfo{
		Email:         claims.Email,
		Name:          claims.Name,
		Issuer:        claims.Issuer,
		Subject:       subject,
		LegacySubject: legacy,
		EmailVerified: true, // gated on xms_edov==true above (domain-owner verified)
	}, nil
}

// SSO state lifetime. The record lives in the state store for this long and is
// consumed (GetDel) by the first callback that presents it.
const ssoStateTTL = 10 * time.Minute

// ssoStateRecord is what the server keeps for one authorize round trip. The
// state sent to the browser and the identity provider is only an opaque handle
// to it, so nothing a redirect interceptor sees (the PKCE verifier included)
// is usable without the server and the browser binding token.
type ssoStateRecord struct {
	Org          string `json:"org"`
	Provider     string `json:"provider"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"cv"`
	BindingHash  string `json:"bh"`
	Reauth       bool   `json:"reauth,omitempty"`
	// RedirectURI is the redirect_uri of the authorize request; the callback
	// must present the same one.
	RedirectURI string `json:"ru"`
}

// stateStoreOrMemory returns the wired store, or an in-process one (single
// replica, tests) created on first use.
func (s *SSOService) stateStoreOrMemory() PKCEVerifierStore {
	if s.stateStore != nil {
		return s.stateStore
	}
	s.memStateOnce.Do(func() { s.memState = NewMemoryPKCEStore() })
	return s.memState
}

// SSOSignInRecorder stamps a member's sign-in through an organization's own
// identity provider (postgres.SSOEnforcementRepository).
type SSOSignInRecorder interface {
	RecordSSOSignIn(ctx context.Context, tenantID, userID shared.ID) error
}

// SetSSOSignInRecorder wires the recorder behind the Require SSO precondition.
func (s *SSOService) SetSSOSignInRecorder(r SSOSignInRecorder) { s.signIns = r }

// SetStateStore wires the shared single-use store for SSO state records.
// Production passes the Redis client so a state is single use across replicas.
func (s *SSOService) SetStateStore(store PKCEVerifierStore) {
	if store != nil {
		s.stateStore = store
	}
}

// ssoStateKey is the HMAC key for state handles, derived from the JWT secret
// with a fixed label so a state signature is never valid for another purpose.
func (s *SSOService) ssoStateKey() []byte {
	h := hmac.New(sha256.New, []byte(s.authConfig.JWTSecret))
	h.Write([]byte("openctem/sso-state/v1"))
	return h.Sum(nil)
}

func ssoStoreKey(handle string) string {
	sum := sha256.Sum256([]byte(handle))
	return "sso_state:" + hex.EncodeToString(sum[:])
}

// newBrowserBinding returns a fresh browser-binding secret.
func newBrowserBinding() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// bindingMatches compares a presented binding secret with the stored hash in
// constant time. An empty secret never matches.
func bindingMatches(binding, wantHash string) bool {
	if binding == "" || wantHash == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashBinding(binding)), []byte(wantHash)) == 1
}

func hashBinding(binding string) string {
	sum := sha256.Sum256([]byte(binding))
	return hex.EncodeToString(sum[:])
}

// generateState creates the server-side state record and returns the opaque
// signed handle (the OAuth `state`), the nonce, the PKCE challenge and the
// browser-binding token. The caller hands the binding token to the browser
// (an HttpOnly cookie) and presents it again at the callback; only its hash is
// stored. The PKCE verifier stays server-side.
func (s *SSOService) generateState(ctx context.Context, orgSlug, provider, redirectURI string, reauth bool) (state, nonce, codeChallenge, binding string, err error) {
	rnd := make([]byte, 24+16)
	if _, err := rand.Read(rnd); err != nil {
		return "", "", "", "", err
	}
	handle := base64.RawURLEncoding.EncodeToString(rnd[:24])
	nonce = base64.RawURLEncoding.EncodeToString(rnd[24:])
	if binding, err = newBrowserBinding(); err != nil {
		return "", "", "", "", err
	}

	verifier, challenge, pkceErr := generatePKCE()
	if pkceErr != nil {
		return "", "", "", "", pkceErr
	}

	rec, mErr := json.Marshal(ssoStateRecord{
		Org: orgSlug, Provider: provider, Nonce: nonce, CodeVerifier: verifier,
		BindingHash: hashBinding(binding), Reauth: reauth, RedirectURI: redirectURI,
	})
	if mErr != nil {
		return "", "", "", "", mErr
	}
	if err := s.stateStoreOrMemory().Set(ctx, ssoStoreKey(handle), string(rec), ssoStateTTL); err != nil {
		return "", "", "", "", fmt.Errorf("store sso state: %w", err)
	}
	return handle + "." + s.signState(handle), nonce, challenge, binding, nil
}

// signState creates an HMAC signature for a state handle.
func (s *SSOService) signState(data string) string {
	h := hmac.New(sha256.New, s.ssoStateKey())
	h.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// ssoState is a consumed SSO state: the org slug, provider, the nonce embedded
// at authorize time (compared against the id_token nonce), the PKCE
// code_verifier (RFC 7636) for the token exchange, and whether the flow asked
// the provider to authenticate the user again.
type ssoState struct {
	org, provider, nonce, codeVerifier, redirectURI string
	reauth                                          bool
	// linkStartedAt is set by CompleteSSOLink alone: when the link started.
	linkStartedAt time.Time
}

// consumeState verifies the handle's signature, takes its record exactly once
// (atomic GetDel, so concurrent or replayed callbacks lose) and checks that the
// presenting browser holds the binding token issued at authorize time. A state
// is spent even when the binding check fails: a stolen callback URL cannot be
// retried with guesses.
func (s *SSOService) consumeState(ctx context.Context, state, binding string) (ssoState, error) {
	handle, sig, ok := strings.Cut(state, ".")
	if !ok || handle == "" || len(handle) > 128 {
		return ssoState{}, errors.New("invalid state format")
	}
	if !hmac.Equal([]byte(sig), []byte(s.signState(handle))) {
		return ssoState{}, errors.New("invalid state signature")
	}
	raw, found, err := s.stateStoreOrMemory().GetDel(ctx, ssoStoreKey(handle))
	if err != nil {
		return ssoState{}, fmt.Errorf("read sso state: %w", err)
	}
	if !found {
		return ssoState{}, errors.New("state unknown, expired or already used")
	}
	var rec ssoStateRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return ssoState{}, errors.New("invalid state record")
	}
	if !bindingMatches(binding, rec.BindingHash) {
		return ssoState{}, errors.New("state not bound to this browser")
	}
	if rec.Org == "" || rec.Provider == "" || rec.CodeVerifier == "" {
		return ssoState{}, errors.New("missing state fields")
	}
	return ssoState{org: rec.Org, provider: rec.Provider, nonce: rec.Nonce, codeVerifier: rec.CodeVerifier,
		redirectURI: rec.RedirectURI, reauth: rec.Reauth}, nil
}

// ssoTokens represents OAuth token response.
type ssoTokens struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
}

// exchangeCode exchanges authorization code for tokens, sending the PKCE
// code_verifier (RFC 7636) so the IdP can bind the code to the earlier
// code_challenge.
func (s *SSOService) exchangeCode(ctx context.Context, clientID, clientSecret, code, redirectURI, tokenURL, codeVerifier string) (*ssoTokens, error) {
	data := url.Values{}
	data.Set("client_id", clientID)
	data.Set("client_secret", clientSecret)
	data.Set("code", code)
	data.Set("redirect_uri", redirectURI)
	data.Set("grant_type", "authorization_code")

	// PKCE: proves possession of the verifier whose S256 hash was sent as the
	// code_challenge at authorize time.
	if codeVerifier != "" {
		data.Set("code_verifier", codeVerifier)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", tokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// SECURITY: Limit response body to 1MB
	body, err := httpsec.ReadLimited(resp.Body, 1<<20)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, &tokenEndpointError{code: oauthErrorCode(body), detail: refusedClientDetail(body),
			cause: httpsec.NewUpstreamStatusError(ctx, "identity provider", resp.StatusCode, body)}
	}

	var tokens ssoTokens
	if err := json.Unmarshal(body, &tokens); err != nil {
		return nil, err
	}

	return &tokens, nil
}

// SSOUserInfo represents user info from SSO provider.
type SSOUserInfo struct {
	Email     string
	Name      string
	AvatarURL string

	// Issuer + Subject are the verified id_token's federated identity, the
	// key the account is found by (federated_identity.go). Empty when the
	// provider returned no id_token to verify: the email then finds the
	// account, under the adoption guards, and nothing is bound.
	Issuer  string
	Subject string
	// LegacySubject is the subject the issuer used for this identity before
	// (Entra: `sub`, now keyed on `oid`); an identity bound under it is
	// re-keyed to Subject.
	LegacySubject string

	// EmailVerified records that the IdP proved ownership of Email (Entra
	// xms_edov==true, or the OIDC email_verified claim). Producers set it true
	// ONLY after that check passes. It gates the proof-before-link claim of a
	// pre-existing passwordless account (Case 2); its zero value (false) is
	// fail-closed, so any producer that forgets to set it refuses the claim.
	EmailVerified bool
}

// getUserInfo fetches user information from the SSO provider.
func (s *SSOService) getUserInfo(ctx context.Context, provider identityproviderdom.Provider, accessToken, userInfoURL string) (*SSOUserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", userInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// SECURITY: Limit response body to 1MB
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return nil, fmt.Errorf("user info failed: %w", httpsec.NewUpstreamStatusError(ctx, "identity provider", resp.StatusCode, body))
	}

	userInfo, err := httpsec.ReadLimited(resp.Body, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("user info: %w", err)
	}
	body := bytes.NewReader(userInfo)
	switch provider {
	case identityproviderdom.ProviderEntraID:
		return s.parseEntraIDUserInfo(body)
	case identityproviderdom.ProviderOkta:
		return s.parseOktaUserInfo(body)
	case identityproviderdom.ProviderGoogleWorkspace:
		return s.parseGoogleUserInfo(body)
	default:
		return nil, ErrSSOProviderUnsupported
	}
}

func (s *SSOService) parseEntraIDUserInfo(body io.Reader) (*SSOUserInfo, error) {
	var data struct {
		Mail              string `json:"mail"`
		UserPrincipalName string `json:"userPrincipalName"`
		DisplayName       string `json:"displayName"`
	}
	if err := json.NewDecoder(body).Decode(&data); err != nil {
		return nil, err
	}

	// SECURITY: Entra ID (via Microsoft Graph /me) does NOT emit an
	// email_verified claim — Graph is a directory API, not an OIDC
	// userinfo endpoint. The trust model is: the tenant-admin
	// configured this IdP, and Azure AD enforces email verification at
	// directory-entry time. Both `mail` and `userPrincipalName` are
	// directory-bound verified identifiers. Account-takeover defence
	// lives in findOrCreateUser's provider-match + PasswordHash check.
	email := data.Mail
	if email == "" {
		email = data.UserPrincipalName
	}

	return &SSOUserInfo{
		Email: email,
		Name:  data.DisplayName,
	}, nil
}

func (s *SSOService) parseOktaUserInfo(body io.Reader) (*SSOUserInfo, error) {
	var data struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"` // OIDC standard claim
		Name          string `json:"name"`
	}
	if err := json.NewDecoder(body).Decode(&data); err != nil {
		return nil, err
	}
	// SECURITY: reject unverified emails. Okta's OIDC userinfo emits the
	// standard email_verified claim; a rogue/misconfigured provider that
	// returns email_verified=false would otherwise let an attacker claim
	// any email address and federate into existing accounts.
	if !data.EmailVerified {
		return nil, fmt.Errorf("okta: %w", ErrEmailUnverifiedAtIDP)
	}
	return &SSOUserInfo{
		Subject:       data.Sub,
		Email:         data.Email,
		Name:          data.Name,
		EmailVerified: true, // gated on the OIDC email_verified claim above
	}, nil
}

func (s *SSOService) parseGoogleUserInfo(body io.Reader) (*SSOUserInfo, error) {
	var data struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"` // OIDC; Workspace also emits this
		Name          string `json:"name"`
		Picture       string `json:"picture"`
	}
	if err := json.NewDecoder(body).Decode(&data); err != nil {
		return nil, err
	}
	// SECURITY: reject unverified emails from Google Workspace. See
	// parseOktaUserInfo for the rationale.
	if !data.EmailVerified {
		return nil, fmt.Errorf("google workspace: %w", ErrEmailUnverifiedAtIDP)
	}
	return &SSOUserInfo{
		Subject:       data.Sub,
		Email:         data.Email,
		Name:          data.Name,
		AvatarURL:     data.Picture,
		EmailVerified: true, // gated on the OIDC email_verified claim above
	}, nil
}

// decideOIDC decides whether the person of a verified OIDC identity gets into
// t, and what has to be stored for it. Nothing is written here.
func (s *SSOService) decideOIDC(ctx context.Context, t *tenantdom.Tenant, userInfo *SSOUserInfo, rp *resolvedProvider) (*userdom.User, pendingAdmission, error) {
	u, p, err := s.findPerson(ctx, t, userInfo, rp)
	if err != nil {
		return nil, p, fmt.Errorf("find or create user: %w", err)
	}
	if s.tenantMemberRepo != nil {
		if err := s.decideMembership(ctx, u, t, rp, userInfo.Email, &p); err != nil {
			return nil, p, err
		}
	}
	return u, p, nil
}

// findPerson finds the account of an identity, or makes the one to create,
// with the link to add. Nothing is written here.
func (s *SSOService) findPerson(ctx context.Context, t *tenantdom.Tenant, userInfo *SSOUserInfo, rp *resolvedProvider) (*userdom.User, pendingAdmission, error) {
	var p pendingAdmission
	if userInfo.Email == "" {
		return nil, p, ErrSSONoEmail
	}
	if rp == nil {
		return nil, p, ErrSSOProviderNotFound
	}
	provider := rp.provider

	// The IdP's (issuer, subject) finds a returning account first, whatever
	// email the IdP now sends for it.
	key := useridentity.Key{Issuer: userInfo.Issuer, Subject: userInfo.Subject}
	if key.Valid() {
		u, ident, err := s.accounts().lookup(ctx, key, userInfo.LegacySubject)
		if err != nil {
			return nil, p, fmt.Errorf("resolve federated identity: %w", err)
		}
		if u != nil {
			p.after(func() { s.returningFederatedUser(ctx, t, u, ident, userInfo) })
			return u, p, nil
		}
	}

	// Unknown identity: the email may name an existing account, adopted only
	// under the proof-before-link guards.
	existingUser, err := s.userRepo.GetByEmail(ctx, userInfo.Email)
	if err == nil && existingUser != nil {
		p, err := s.adoptExisting(ctx, t, existingUser, userInfo, provider)
		return existingUser, p, err
	}

	// No account yet. The organization's SSO is what admits new people,
	// independent of public self-registration
	// (the sign-up policy): the account is created only when this login
	// would be just-in-time provisioned into the organization (auto-provision
	// on, DNS-verified email domain, allowed domains). Checking BEFORE creating
	// the account means a refused login leaves no orphan account behind.
	// The one admission rule (signup.Admit): only an organization's SSO admits
	// a new person here, in either sign-up mode.
	if !signupdom.Admit(signupdom.Default(), signupdom.Identity{
		Intent:      signupdom.IntentAccount,
		JITEligible: s.jitProvisioningAllowed(ctx, t, rp, userInfo.Email),
	}).Admitted() {
		s.logger.Warn("SSO login refused: no account and just-in-time provisioning not permitted",
			"provider", provider, "source", rp.source)
		return nil, p, ErrSSONotAMember
	}

	// Map identity provider to auth provider
	authProvider := s.mapAuthProvider(provider)

	// Create new user
	// NewFederatedUser (not NewOAuthUser) so Okta / generic-OIDC providers —
	// which mapAuthProvider maps to AuthProviderOIDC — can actually create an
	// account; NewOAuthUser rejects OIDC and broke first-login for those IdPs.
	newUser, err := userdom.NewFederatedUser(userInfo.Email, userInfo.Name, userInfo.AvatarURL, authProvider)
	if err != nil {
		return nil, p, err
	}
	p.NewUser = newUser
	if key.Valid() {
		if p.Identity, err = s.newIdentity(newUser, key); err != nil {
			return nil, p, ErrSSODomainNotAllowed // newIdentity logged the cause
		}
	}
	p.after(func() {
		s.accountCreated(ctx, newUser, t)
		s.logger.Info("created SSO user", "user_id", newUser.ID().String(), "email", userInfo.Email, "provider", provider)
	})
	return newUser, p, nil
}

// accountCreated records the sign-up of an account an organization admitted.
func (s *SSOService) accountCreated(ctx context.Context, u *userdom.User, t *tenantdom.Tenant) {
	recordSignup(ctx, s.signups, signupevent.Event{Kind: signupevent.KindAccountCreated, Source: signupevent.SourceSSO,
		Email: u.Email(), TenantID: t.ID(), UserID: u.ID()})
}

// returningFederatedUser completes the login of an account found by its
// (issuer, subject). The email the IdP sends now is adopted only for an
// account without a password, when this organization DNS-verified its domain
// and no other account holds it; otherwise the account keeps its email and
// the login still succeeds.
func (s *SSOService) returningFederatedUser(ctx context.Context, t *tenantdom.Tenant, u *userdom.User,
	ident *useridentity.Identity, userInfo *SSOUserInfo) *userdom.User {
	acc := s.accounts()
	// A password account keeps its own address: it linked this sign-in
	// explicitly (sso_link.go), and its address is how it signs in and
	// recovers its password, so one organization's identity provider never
	// rewrites it.
	var prev string
	var changed bool
	if !isPasswordAccount(u) {
		prev, changed = acc.adoptProviderEmail(ctx, u, userInfo.Email, func(ctx context.Context, email string) error {
			return s.requireFederatedDomainProof(ctx, t, email)
		})
	}
	syncFederatedProfile(u, userInfo.Name)
	u.UpdateLastLogin()
	s.voidPasswordLink(u)
	acc.saveLogin(ctx, u, prev, changed)
	acc.markUsed(ctx, ident)
	return u
}

// adoptExisting applies the proof-before-link / account-takeover guard to an
// existing account a federated login names, and returns the link to add and the
// login to record. It is the SINGLE place adoption is authorized, so BOTH the normal
// lookup path and the create-race retry path enforce the same checks. Matching
// an email is NEVER, on its own, enough to bind a federated identity — the four
// pre-existing-account cases are handled as follows (fail-closed):
//
//	Case 4 (same IdP identity already bound): never reaches here — the
//	   returning user is found by (issuer, subject) in findPerson.
//	Case 3 (a DIFFERENT federated identity bound): a different auth provider,
//	   another issuer, or another subject at the same issuer — rejected
//	   (cross-IdP takeover). The provider enum is coarse (every Okta org /
//	   generic OIDC IdP collapse to AuthProviderOIDC), so the identity check
//	   below is what actually distinguishes IdPs and people.
//	Case 1 (a real password-backed local account, no federated identity): never
//	   silently linked. Refused with ErrAccountLinkRequiresVerification so the
//	   user signs in with their existing password first, then links the IdP from
//	   an authenticated session (proof of ownership).
//	Case 2 (a claimable PASSWORDLESS local account — invited / SCIM-provisioned,
//	   the classic pre-hijack target): only claimable when ownership is provable
//	   WITHOUT a password — the IdP verified the email AND the email domain is a
//	   DNS-verified domain of THIS tenant (see requireClaimableOwnershipProof).
//	   Otherwise refused, so an attacker cannot claim an invited seat.
func (s *SSOService) adoptExisting(ctx context.Context, t *tenantdom.Tenant, existingUser *userdom.User, userInfo *SSOUserInfo, provider identityproviderdom.Provider) (pendingAdmission, error) {
	var p pendingAdmission
	existingProvider := existingUser.AuthProvider()
	expectedProvider := s.mapAuthProvider(provider)

	if existingProvider != expectedProvider {
		// The federated login's provider does not match the one that created the
		// account. A non-local existing account is bound to a DIFFERENT federated
		// provider (Case 3) — reject outright.
		if existingProvider != userdom.AuthProviderLocal {
			s.logger.Warn("SSO login blocked: email registered with a different auth provider",
				"email", userInfo.Email,
				"existing_provider", existingProvider,
				"sso_provider", expectedProvider,
			)
			return p, ErrSSODifferentMethod
		}

		// The existing account is LOCAL. A password-backed local account is a real,
		// activated account (Case 1) — proof-before-link: never adopt it on the
		// strength of a matching federated email. The user must authenticate with
		// their password first and link the IdP explicitly.
		if existingUser.PasswordHash() != nil {
			s.logger.Warn("SSO login blocked: email owns a password account; proof-before-link required",
				"email", userInfo.Email, "sso_provider", expectedProvider)
			return p, ErrAccountLinkRequiresVerification
		}

		// The existing account is a claimable, passwordless local account (Case 2 —
		// invited / SCIM-provisioned). Require provable ownership before binding.
		if err := s.requireClaimableOwnershipProof(ctx, t, userInfo); err != nil {
			return p, err
		}
	}

	// The IdP's identity was not found (findPerson looks it up first),
	// so the account holds no binding for it. An account bound to another
	// subject at the same IdP, or to another IdP, is a different person's
	// account: refused (Case 3). Matching the email is never enough.
	key := useridentity.Key{Issuer: userInfo.Issuer, Subject: userInfo.Subject}
	if key.Valid() {
		sameIssuer, otherIssuer, err := s.accounts().boundIdentities(ctx, existingUser, key)
		if err != nil {
			return p, fmt.Errorf("check federated identities: %w", err)
		}
		if sameIssuer {
			s.logger.Warn("SSO login blocked: email bound to another subject at this identity provider",
				"email", userInfo.Email, "issuer", userInfo.Issuer)
			return p, fmt.Errorf("%w: %w", ErrSSODifferentMethod, ErrFederatedIdentityConflict)
		}
		if otherIssuer != nil {
			s.logger.Warn("SSO login blocked: email bound to a different identity provider",
				"email", userInfo.Email,
				"bound_issuer", otherIssuer.Key.Issuer,
				"login_issuer", userInfo.Issuer,
			)
			return p, ErrSSODifferentMethod
		}
	}

	// Same provider type and no binding to match: every Okta/generic OIDC IdP
	// collapses to the same provider type, so the type match proves nothing
	// and any organization's IdP could assert this email. Require the
	// organization to have DNS-proven the email domain before adopting (and,
	// below, binding) the account.
	if existingProvider == expectedProvider {
		if err := s.requireFederatedDomainProof(ctx, t, userInfo.Email); err != nil {
			s.logger.Warn("SSO login blocked: account has no matching IdP binding and the email domain is not DNS-verified for this organization",
				"sso_provider", expectedProvider)
			return p, ErrAccountLinkRequiresVerification
		}
	}

	if key.Valid() {
		ident, err := s.newIdentity(existingUser, key)
		if err != nil {
			return p, ErrSSODomainNotAllowed // newIdentity logged the cause
		}
		p.Identity = ident
	}
	p.after(func() { s.recordAdoptedLogin(ctx, existingUser, userInfo.Name) })
	return p, nil
}

// recordAdoptedLogin records the first login of an existing account through an
// organization.
func (s *SSOService) recordAdoptedLogin(ctx context.Context, u *userdom.User, name string) {
	syncFederatedProfile(u, name)
	u.UpdateLastLogin()
	s.voidPasswordLink(u)
	if err := s.userRepo.Update(ctx, u); err != nil {
		s.logger.Warn("failed to update last login", "error", err)
	}
}

// voidPasswordLink clears an outstanding set-password or reset link of a
// password-less account that this organization's SSO signs in
// (managed_sign_in.go); the caller saves the account.
func (s *SSOService) voidPasswordLink(u *userdom.User) {
	if voidPasswordLinkOnSSO(u) {
		s.logger.Info("outstanding password link voided by single sign-on", "user_id", u.ID().String())
	}
}

// syncFederatedProfile re-syncs, on each SSO login, the only attribute that is
// safe to take from the identity provider: the display name. Email (the
// account key), password, roles and memberships are never changed by a login;
// role changes go through the organization's administrators or SCIM.
func syncFederatedProfile(u *userdom.User, idpName string) {
	name := strings.TrimSpace(idpName)
	if name == "" || name == u.Name() || len(name) > 255 {
		return
	}
	u.UpdateProfile(name, u.Phone(), u.AvatarURL())
}

// requireClaimableOwnershipProof authorizes a federated login to CLAIM a
// pre-existing PASSWORDLESS local account (Case 2 — an invited / SCIM seat).
// Because such an account has no password, the only safe proof of ownership is:
//
//  1. the IdP verified the email (xms_edov / email_verified — captured on
//     userInfo.EmailVerified by the producers), AND
//  2. the email's domain is a DNS-verified domain of THIS tenant.
//
// Together these prove both that the IdP vouches for the address and that the
// tenant owns the domain the seat belongs to — so the claim cannot be forged by
// an attacker who merely presents a matching email. Fail-closed at every branch:
// a missing tenant, missing/unverified email, unparseable domain, an unwired or
// erroring domain verifier, or an unverified domain all refuse the claim.
func (s *SSOService) requireClaimableOwnershipProof(ctx context.Context, t *tenantdom.Tenant, userInfo *SSOUserInfo) error {
	if t == nil {
		s.logger.Warn("account claim refused: no tenant context (fail-closed)", "email", userInfo.Email)
		return ErrAccountLinkRequiresVerification
	}
	// (1) The IdP must have proven the email. Upstream producers already refuse an
	// unverified email, so this is a defense-in-depth assertion local to the gate.
	if !userInfo.EmailVerified {
		s.logger.Warn("account claim refused: email not IdP-verified",
			"email", userInfo.Email, "tenant_id", t.ID().String())
		return ErrAccountLinkRequiresVerification
	}
	emailDomain := ""
	if parts := strings.SplitN(userInfo.Email, "@", 2); len(parts) == 2 {
		emailDomain = strings.ToLower(strings.TrimSpace(parts[1]))
	}
	if emailDomain == "" {
		return ErrAccountLinkRequiresVerification
	}
	// (2) The tenant must have DNS-proven it owns the domain. Without the verifier
	// wired we cannot establish ownership → refuse (fail-closed), rather than fall
	// back to the weaker AllowedDomains list, which is admin-asserted not DNS-proven.
	if s.domainVerifier == nil {
		s.logger.Warn("account claim refused: domain verifier not wired (fail-closed)",
			"email", userInfo.Email, "tenant_id", t.ID().String())
		return ErrAccountLinkRequiresVerification
	}
	verified, err := s.domainVerifier.IsVerifiedDomain(ctx, t.ID().String(), emailDomain)
	if err != nil {
		s.logger.Warn("account claim refused: verified-domain check failed (fail-closed)",
			"email", userInfo.Email, "tenant_id", t.ID().String(), "error", err)
		return ErrAccountLinkRequiresVerification
	}
	if !verified {
		s.logger.Warn("account claim refused: email domain is not DNS-verified for this tenant",
			"email", userInfo.Email, "tenant_id", t.ID().String(), "domain", emailDomain)
		return ErrAccountLinkRequiresVerification
	}
	s.logger.Info("federated login claimed a passwordless account (verified email + DNS-verified domain)",
		"email", userInfo.Email, "tenant_id", t.ID().String(), "domain", emailDomain)
	return nil
}

// mapAuthProvider maps identity provider to user auth provider.
func (s *SSOService) mapAuthProvider(provider identityproviderdom.Provider) userdom.AuthProvider {
	switch provider {
	case identityproviderdom.ProviderEntraID:
		return userdom.AuthProviderMicrosoft
	case identityproviderdom.ProviderGoogleWorkspace:
		return userdom.AuthProviderGoogle
	case identityproviderdom.ProviderOkta:
		return userdom.AuthProviderOIDC
	default:
		return userdom.AuthProviderOIDC
	}
}

// createSession creates a new session for the user. authMethod records how the
// identity was federated (AuthMethodSSO for OIDC/OAuth, AuthMethodSAML for a
// SAML assertion) and idpTenant the organization whose identity provider
// issued it. Together they make the session an SSO sign-in OF that
// organization only: it is exempt from that organization's SSO enforcement and
// 2FA requirement (an SSO-enforced organization must admit the very login
// method it requires), but users are global, so for every other organization
// the account belongs to it is treated as a password session
// (Session.FederatedFor).
// federatedBinding carries the IdP session identifiers captured from a verified
// id_token so createSession can persist them for OIDC Back-Channel Logout. All
// fields may be empty (a provider may omit sid or return no id_token).
type federatedBinding struct {
	issuer string
	sid    string
	sub    string
	// authTime is when the provider last authenticated the user (id_token
	// auth_time, SAML AuthnInstant); zero when the provider did not say.
	authTime time.Time
	// mfa: the provider proved a second factor for this sign-in (OIDC amr
	// "mfa", SAML multi-factor AuthnContext). Recorded on the session.
	mfa bool
	// connection is the organization's connection the person came through.
	connection shared.ID
}

// freshAuthMaxAge is how old the provider's authentication may be when a
// flow asked for a fresh one (prompt=login / ForceAuthn): the user signed in
// at the provider and was sent straight back.
const freshAuthMaxAge = 5 * time.Minute

func (s *SSOService) createSession(ctx context.Context, u *userdom.User, authMethod sessiondom.AuthMethod, idpTenant shared.ID, fed federatedBinding) (*SessionResult, error) {
	// A break-glass account signs in on the admin console only.
	if refuseBreakGlass(ctx, s.breakGlassGate, s.logger, u, "sso") {
		return nil, ErrSSOExchangeFailed
	}
	// A blocked or suspended account opens no session (it would only 401).
	if !u.IsActive() {
		return nil, ErrAccountSuspended
	}
	// Bind the token to its session: generate the session id first, embed it in
	// the JWT, then persist the session under the SAME id — so an SSO session is
	// revocable (mirrors the password Login flow). Previously the token was
	// minted with an empty session id, leaving the token and session row
	// unlinked, so the SSO access token could not be revoked.
	sessionID := shared.NewID()
	tokenPair, err := s.tokenGenerator.GenerateTokenPair(u.ID().String(), sessionID.String(), "user")
	if err != nil {
		return nil, fmt.Errorf("generate tokens: %w", err)
	}

	ci := clientInfoFrom(ctx)
	newSession, err := sessiondom.NewWithID(
		sessionID,
		u.ID(),
		tokenPair.AccessToken,
		ci.IP,
		ci.UserAgent,
		s.authConfig.SessionDuration,
	)
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	// Stamp the session as federated, issued by idpTenant's identity provider.
	// Default to SSO for any unspecified/invalid federated method.
	if !authMethod.IsFederated() {
		authMethod = sessiondom.AuthMethodSSO
	}
	newSession.SetAuthMethod(authMethod)
	newSession.SetIDPTenant(idpTenant)
	newSession.SetIDPConnection(fed.connection)
	newSession.SetMFAEvidence(fed.mfa)

	// Persist the IdP session binding (issuer/sid/sub) so an OIDC Back-Channel
	// Logout from this provider can revoke exactly this session. Only stamped
	// when an issuer is present (a verified id_token was seen).
	if fed.issuer != "" {
		newSession.SetFederatedBinding(fed.issuer, fed.sid, fed.sub)
	}

	if err := s.sessionRepo.Create(ctx, newSession); err != nil {
		// Turned off while the person was at the provider: the same answer as
		// starting to sign in now.
		if errors.Is(err, sessiondom.ErrConnectionOff) {
			return nil, ErrSSOProviderInactive
		}
		return nil, fmt.Errorf("save session: %w", err)
	}
	runSignInHook(ctx, s.onSignIn, u.ID())
	s.stampProviderAuthentication(ctx, newSession, fed.authTime)

	refreshTokenEntity, err := sessiondom.NewRefreshToken(
		u.ID(),
		newSession.ID(),
		tokenPair.RefreshToken,
		s.authConfig.RefreshTokenDuration,
	)
	if err != nil {
		return nil, fmt.Errorf("create refresh token: %w", err)
	}

	if err := s.refreshTokenRepo.Create(ctx, refreshTokenEntity); err != nil {
		return nil, fmt.Errorf("save refresh token: %w", err)
	}
	issuingTenant := ""
	if !idpTenant.IsZero() {
		issuingTenant = idpTenant.String()
		if s.signIns != nil {
			if err := s.signIns.RecordSSOSignIn(ctx, idpTenant, u.ID()); err != nil {
				s.logger.Warn("failed to record the SSO sign-in", "tenant_id", issuingTenant, "error", logger.SanitizeError(err))
			}
		}
	}
	auditFederatedLogin(ctx, s.audit, s.logger, u, issuingTenant, sessionID.String(), string(authMethod), fed.issuer)

	return &SessionResult{
		AccessToken:  tokenPair.AccessToken,
		RefreshToken: tokenPair.RefreshToken,
	}, nil
}

// ErrSSOFederatedTakeover is returned when a federated (e.g. SAML) login
// resolves to an existing password-backed local account — logging into it from
// an external assertion would be account takeover.
var ErrSSOFederatedTakeover = errors.New("email is registered with a password; federated login not allowed")

// ErrSSOFederatedNotMember is returned when a federated login matches an
// existing global user who is not a member of the target tenant — blocking a
// malicious tenant from forging an assertion for another tenant's user.
var ErrSSOFederatedNotMember = errors.New("federated login not permitted: user is not a member of this organization")

// ErrSSOFederatedDomainUnverified is returned when a federated login matches an
// existing account whose email domain the organization has not DNS-verified:
// the organization's IdP cannot vouch for an identity on a domain it does not
// own.
var ErrSSOFederatedDomainUnverified = errors.New("federated login not permitted: email domain is not verified for this organization")

// requireFederatedDomainProof reports whether the organization t has DNS-proven
// the domain of email. Fail-closed: an unparseable email, an unwired or failing
// verifier, or an unverified domain all refuse.
func (s *SSOService) requireFederatedDomainProof(ctx context.Context, t *tenantdom.Tenant, email string) error {
	at := strings.LastIndex(email, "@")
	if t == nil || at < 0 {
		return ErrSSOFederatedDomainUnverified
	}
	emailDomain := strings.ToLower(strings.TrimSpace(email[at+1:]))
	if emailDomain == "" || s.domainVerifier == nil {
		return ErrSSOFederatedDomainUnverified
	}
	verified, err := s.domainVerifier.IsVerifiedDomain(ctx, t.ID().String(), emailDomain)
	if err != nil {
		s.logger.Error("federated login: the verified-domain check failed", "tenant_id", t.ID().String(), "error", err)
	}
	if err != nil || !verified {
		return ErrSSOFederatedDomainUnverified
	}
	return nil
}

// CompleteFederatedLogin issues an OpenCTEM session for an externally
// authenticated identity (e.g. a validated SAML assertion). It finds-or-creates
// a claimable passwordless user, blocks takeover of password-backed local
// accounts, auto-provisions tenant membership when requested, and creates the
// session. Reused by the SAML SP flow so it shares the SSO session machinery.
func (s *SSOService) CompleteFederatedLogin(ctx context.Context, t *tenantdom.Tenant, email, name, defaultRole string, autoProvision bool) (*SSOCallbackResult, error) {
	return s.completeFederatedLogin(ctx, t, email, name, defaultRole, autoProvision, federatedBinding{}, useridentity.Key{}, "")
}

// completeFederatedLogin is CompleteFederatedLogin with the time the
// provider authenticated the user (SAML AuthnInstant), which opens the
// step-up window when it is recent, and the assertion's identity (issuer +
// Entra object id or persistent NameID, scoped to t; empty when the IdP sent
// no immutable id). legacySubject is a subject the identity was bound under
// before (samlIdentity); a binding found under it is re-keyed.
//
//nolint:cyclop // one decision tree: returning identity, existing email, new account
func (s *SSOService) completeFederatedLogin(ctx context.Context, t *tenantdom.Tenant, email, name, defaultRole string,
	autoProvision bool, fed federatedBinding, key useridentity.Key, legacySubject string) (*SSOCallbackResult, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return nil, ErrSSONoEmail
	}

	// The identity is trusted only inside the organization whose IdP
	// certificate signed it: never look it up, or bind it, platform-wide.
	if key.Valid() && (key.ScopeTenantID == nil || *key.ScopeTenantID != t.ID()) {
		return nil, ErrSSOFederatedNotMember
	}

	if key.Valid() {
		found, ident, lerr := s.accounts().lookup(ctx, key, legacySubject)
		if lerr != nil {
			return nil, fmt.Errorf("resolve federated identity: %w", lerr)
		}
		if found != nil {
			// Bound earlier in this organization; the person must still be a
			// member of it (an offboarded member's identity row survives).
			if err := s.requireFederatedMembership(ctx, found, t); err != nil {
				return nil, err
			}
			acc := s.accounts()
			prev, changed := acc.adoptProviderEmail(ctx, found, email, func(ctx context.Context, e string) error {
				return s.requireFederatedDomainProof(ctx, t, e)
			})
			syncFederatedProfile(found, name)
			found.UpdateLastLogin()
			s.voidPasswordLink(found)
			acc.saveLogin(ctx, found, prev, changed)
			acc.markUsed(ctx, ident)
			return s.federatedSessionResult(ctx, found, t, fed)
		}
	}

	u, err := s.admit(ctx, func(again bool) (*userdom.User, pendingAdmission, error) {
		return s.decideSAML(ctx, t, email, name, defaultRole, autoProvision, key, again)
	})
	if err != nil {
		return nil, err
	}
	// A membership that waits for an administrator's approval gets no
	// session in the organization (RFC-058).
	if s.tenantMemberRepo != nil {
		if m, gErr := s.tenantMemberRepo.GetMembership(ctx, u.ID(), t.ID()); gErr == nil && m != nil && m.AwaitsApproval() {
			return nil, ErrSSOAwaitingApproval
		}
	}

	return s.federatedSessionResult(ctx, u, t, fed)
}

// decideSAML decides whether the person of a verified assertion that is not
// linked yet gets into t, and what has to be stored for it. Nothing is written
// here. again: another sign-in stored something meanwhile.
func (s *SSOService) decideSAML(ctx context.Context, t *tenantdom.Tenant, email, name, defaultRole string,
	autoProvision bool, key useridentity.Key, again bool) (*userdom.User, pendingAdmission, error) {
	var p pendingAdmission
	if again && key.Valid() {
		u, err := s.samlAccountMadeMeanwhile(ctx, t, key, email, defaultRole, &p)
		if u != nil || err != nil {
			return u, p, err
		}
	}
	existing, err := s.userRepo.GetByEmail(ctx, email)
	if err != nil && !shared.IsNotFound(err) {
		// A failed lookup is not "no such account".
		return nil, p, fmt.Errorf("look up account: %w", err)
	}
	if err == nil && existing != nil {
		p.Identity, err = s.admitExistingSAMLAccount(ctx, existing, t, email, key)
		p.after(func() { s.recordAdoptedLogin(ctx, existing, name) })
		return existing, p, err
	}

	// No account yet: the organization's SSO admits new people only through
	// just-in-time provisioning (auto-provision on, DNS-verified email
	// domain, allowed domains).
	if !s.jitProvisioningAllowed(ctx, t, &resolvedProvider{autoProvision: autoProvision, source: "saml"}, email) {
		s.logger.Warn("federated login refused: no account and just-in-time provisioning not permitted",
			"tenant_id", t.ID().String())
		return nil, p, ErrSSONotAMember
	}
	// A claimable passwordless local user (same shape as an invite).
	u, err := userdom.New(email, name)
	if err != nil {
		s.logger.Error("federated login: the new account could not be made", "tenant_id", t.ID().String(), "error", err)
		return nil, p, shared.ErrValidation
	}
	p.NewUser = u
	if key.Valid() {
		if p.Identity, err = s.newIdentity(u, key); err != nil {
			return nil, p, err
		}
	}
	p.after(func() { s.accountCreated(ctx, u, t) })
	if s.tenantMemberRepo != nil {
		if err := s.addMembership(ctx, u, t, email, defaultRole, &p); err != nil {
			return nil, p, err
		}
	}
	return u, p, nil
}

// samlAccountMadeMeanwhile finds the account that the same person's other first
// sign-in made and linked between the lookup and the insert (nil: none). An
// older server stores the membership later than the account, so a missing one
// is added; a person who was removed from t is refused.
func (s *SSOService) samlAccountMadeMeanwhile(ctx context.Context, t *tenantdom.Tenant, key useridentity.Key,
	email, defaultRole string, p *pendingAdmission) (*userdom.User, error) {
	found, _, err := s.accounts().lookup(ctx, key, "")
	if err != nil {
		return nil, fmt.Errorf("resolve federated identity: %w", err)
	}
	if found == nil || s.tenantMemberRepo == nil {
		return found, nil
	}
	m, err := s.tenantMemberRepo.GetMembership(ctx, found.ID(), t.ID())
	if err != nil && !shared.IsNotFound(err) {
		return nil, fmt.Errorf("look up membership: %w", err)
	}
	if m == nil {
		return found, s.addMembership(ctx, found, t, email, defaultRole, p)
	}
	if m.IsOffboarded() {
		return nil, ErrSSOFederatedNotMember
	}
	return found, nil
}

// admitExistingSAMLAccount lets t's SAML IdP sign in an existing account
// found by email: never a password account, only a member of t, only on a
// domain t DNS-verified. It returns the link to add (nil: none).
func (s *SSOService) admitExistingSAMLAccount(ctx context.Context, u *userdom.User, t *tenantdom.Tenant,
	email string, key useridentity.Key) (*useridentity.Identity, error) {
	// Account-takeover guard: a password-backed local account must not be
	// accessible via an external assertion.
	if u.AuthProvider() == userdom.AuthProviderLocal && u.PasswordHash() != nil {
		return nil, ErrSSOFederatedTakeover
	}
	// Cross-tenant takeover guard: users are global, so GetByEmail can match a
	// user who belongs to a DIFFERENT tenant. A federated assertion (SAML in
	// particular, where the tenant admin holds the IdP signing key) must not
	// bind to a pre-existing user unless they are already a member of THIS
	// tenant — otherwise a malicious tenant could forge an assertion for any
	// global email and mint a session as that victim. Brand-new users (no
	// match) are created + auto-provisioned below; existing users must have
	// been invited (membership) first. Fail closed on lookup error.
	if err := s.requireFederatedMembership(ctx, u, t); err != nil {
		return nil, err
	}
	// Membership alone does not let this organization's IdP speak for the
	// account. Users are global: an organization can make someone a member
	// (an accepted invitation, SCIM, an admin add) without owning their
	// identity, and a session minted here is exchangeable for every other
	// organization the account belongs to. So the organization must have
	// DNS-proven the email domain — the same proof the OIDC path demands
	// before it claims an existing passwordless account
	// (requireClaimableOwnershipProof) and that JIT demands for new users.
	if err := s.requireFederatedDomainProof(ctx, t, email); err != nil {
		s.logger.Warn("federated login refused: email domain is not DNS-verified for this organization",
			"user_id", u.ID().String(), "tenant_id", t.ID().String())
		return nil, err
	}
	return s.newSAMLIdentity(ctx, u, t, key)
}

// newSAMLIdentity is the link of the assertion's identity to an existing account
// that passed the membership and domain checks. The identity was not found
// by lookup, so an account already bound to another subject at this IdP is
// someone else's: refused.
//
// No identity (an older configuration that still accepts an assertion
// without a stable subject): nothing to bind, and an account that already
// has a stable subject bound in t is never matched by email alone. Its
// subject is how it is found; an email-only assertion naming it is another
// person's (a reassigned or edited address), refused.
func (s *SSOService) newSAMLIdentity(ctx context.Context, u *userdom.User, t *tenantdom.Tenant, key useridentity.Key) (*useridentity.Identity, error) {
	if !key.Valid() {
		bound, err := s.accounts().hasScopedIdentity(ctx, u, t.ID())
		if err != nil {
			return nil, fmt.Errorf("check federated identities: %w", err)
		}
		if bound {
			s.logger.Warn("federated login refused: the account has a stable subject in this organization and the assertion has none",
				"user_id", u.ID().String(), "tenant_id", t.ID().String())
			return nil, ErrFederatedIdentityConflict
		}
		return nil, nil //nolint:nilnil // nothing to link
	}
	sameIssuer, _, err := s.accounts().boundIdentities(ctx, u, key)
	if err != nil {
		return nil, fmt.Errorf("check federated identities: %w", err)
	}
	if sameIssuer {
		s.logger.Warn("federated login refused: email bound to another subject at this identity provider",
			"user_id", u.ID().String(), "tenant_id", t.ID().String())
		return nil, ErrFederatedIdentityConflict
	}
	return s.newIdentity(u, key)
}

// requireFederatedMembership admits an existing account through t's SAML IdP
// only when it is a member of t (not offboarded, not waiting for approval).
// Fail closed on lookup error.
func (s *SSOService) requireFederatedMembership(ctx context.Context, u *userdom.User, t *tenantdom.Tenant) error {
	if s.tenantMemberRepo == nil {
		return nil
	}
	m, mErr := s.tenantMemberRepo.GetMembership(ctx, u.ID(), t.ID())
	if mErr != nil || m == nil || m.IsOffboarded() {
		s.logger.Warn("federated login refused: user is not a member of the target tenant",
			"user_id", u.ID().String(), "tenant_id", t.ID().String())
		return ErrSSOFederatedNotMember
	}
	if m.AwaitsApproval() {
		return ErrSSOAwaitingApproval
	}
	return nil
}

// federatedSessionResult issues the session of a SAML login.
func (s *SSOService) federatedSessionResult(ctx context.Context, u *userdom.User, t *tenantdom.Tenant, fed federatedBinding) (*SSOCallbackResult, error) {
	// Federated via a validated SAML assertion → stamped 'saml', issued by this
	// tenant's IdP (exempt from this tenant's enforcement only — it IS this
	// tenant's SSO login). No OIDC id_token binding — SAML single
	// logout is out of scope for the OIDC back-channel path.
	if err := s.recordOrganizationSignIn(ctx, u, t); err != nil {
		return nil, err
	}
	sessionResult, err := s.createSession(ctx, u, sessiondom.AuthMethodSAML, t.ID(), federatedBinding{authTime: fed.authTime, mfa: fed.mfa, connection: fed.connection})
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	return &SSOCallbackResult{
		AccessToken:  sessionResult.AccessToken,
		RefreshToken: sessionResult.RefreshToken,
		ExpiresIn:    int64(s.authConfig.AccessTokenDuration.Seconds()),
		TokenType:    tokenTypeBearer,
		User:         u,
		TenantID:     t.ID().String(),
		TenantSlug:   t.Slug(),
	}, nil
}

// === Admin CRUD operations for identity provider configurations ===

// CreateProviderInput is the input for creating an identity provider config.
type CreateProviderInput struct {
	TenantID         string
	Provider         string
	DisplayName      string
	ClientID         string
	ClientSecret     string // Plaintext - will be encrypted
	IssuerURL        string
	TenantIdentifier string
	// DirectoryDomain is the domain the Entra directory was found by,
	// already checked (CheckDirectoryDomain). Empty: the GUID was entered.
	DirectoryDomain string
	// ClientSecretExpiresOn is a day (2006-01-02) or empty.
	ClientSecretExpiresOn string
	Scopes                []string
	AllowedDomains        []string
	AutoProvision         bool
	DefaultRole           string
	CreatedBy             string
}

// validateDefaultRole checks that the default role is one just-in-time
// provisioning may give (tenant.JITRoles). Owner and admin are excluded (owner
// decision B18): an IdP misconfiguration must not provision administrators;
// admins are promoted explicitly.
func validateDefaultRole(role string) error {
	if role == "" {
		return nil // Will use entity default ("viewer")
	}
	if !tenantdom.IsJITRole(role) {
		return fmt.Errorf("%w: must be viewer, remediator or member", ErrSSOInvalidDefaultRole)
	}
	return nil
}

// validateTenantIdentifier validates the tenant identifier to prevent SSRF.
// For Okta, this must be a valid https URL. For Entra ID, it's a directory/tenant ID.
func validateTenantIdentifier(provider identityproviderdom.Provider, tid string) error {
	if provider == identityproviderdom.ProviderEntraID {
		// An organization's Entra provider is pinned to its directory: the
		// id_token's tid must equal it. A multi-tenant authority (empty,
		// common, organizations, consumers) would accept accounts of every
		// Microsoft directory, personal accounts included, and a domain name
		// never equals the token's tid.
		if !isEntraDirectoryID(tid) {
			return fmt.Errorf("%w: the Directory (tenant) ID must be the directory's GUID (common, organizations, consumers and domain names are not accepted)", identityproviderdom.ErrInvalidConfig)
		}
		return nil
	}
	if tid == "" {
		return nil
	}
	switch provider {
	case identityproviderdom.ProviderOkta:
		// Okta tenant identifier is the org URL (e.g., https://dev-123456.okta.com)
		parsed, err := url.Parse(tid)
		if err != nil {
			return fmt.Errorf("%w: invalid Okta org URL", identityproviderdom.ErrInvalidConfig)
		}
		if parsed.Scheme != "https" {
			return fmt.Errorf("%w: Okta org URL must use https", identityproviderdom.ErrInvalidConfig)
		}
		if parsed.Host == "" {
			return fmt.Errorf("%w: Okta org URL missing host", identityproviderdom.ErrInvalidConfig)
		}
		// Prevent SSRF: only allow known Okta domains
		host := strings.ToLower(parsed.Host)
		if !strings.HasSuffix(host, ".okta.com") && !strings.HasSuffix(host, ".oktapreview.com") {
			return fmt.Errorf("%w: Okta org URL must end with .okta.com or .oktapreview.com", identityproviderdom.ErrInvalidConfig)
		}
	}
	return nil
}

// entraDirectoryIDPattern is the canonical form of an Entra directory id.
var entraDirectoryIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// isEntraDirectoryID reports whether tid names exactly one Entra directory
// (its GUID). It also keeps the value safe to place in the authority URL path.
func isEntraDirectoryID(tid string) bool {
	return entraDirectoryIDPattern.MatchString(tid)
}

// IsEntraDirectoryID is isEntraDirectoryID for the services that check a
// typed ID before it is stored.
func IsEntraDirectoryID(id string) bool { return isEntraDirectoryID(id) }

// validateScopes validates that requested scopes are reasonable. A non-empty
// scope list must include "openid": sign-in verifies the provider's id_token,
// which the provider issues only for that scope. An empty list means the
// defaults, which include it.
func validateScopes(scopes []string) error {
	if len(scopes) > 20 {
		return fmt.Errorf("%w: too many scopes (max 20)", identityproviderdom.ErrInvalidConfig)
	}
	for _, scope := range scopes {
		if len(scope) > 128 {
			return fmt.Errorf("%w: scope too long (max 128 chars)", identityproviderdom.ErrInvalidConfig)
		}
	}
	if len(scopes) > 0 && !hasOpenIDScope(scopes) {
		return fmt.Errorf(`%w: scopes must include "openid" (sign-in verifies the provider's id_token)`, identityproviderdom.ErrInvalidConfig)
	}
	return nil
}

func hasOpenIDScope(scopes []string) bool {
	for _, sc := range scopes {
		if strings.TrimSpace(sc) == "openid" {
			return true
		}
	}
	return false
}

// withOpenIDScope returns scopes with "openid" first if it is missing. A
// provider saved before "openid" was required keeps working: its authorize
// request asks for the id_token that the callback now requires.
func withOpenIDScope(scopes []string) []string {
	if hasOpenIDScope(scopes) {
		return scopes
	}
	return append([]string{"openid"}, scopes...)
}

// validateAllowedDomains validates allowed email domains.
func validateAllowedDomains(domains []string) error {
	if len(domains) > 100 {
		return fmt.Errorf("%w: too many allowed domains (max 100)", identityproviderdom.ErrInvalidConfig)
	}
	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			return fmt.Errorf("%w: empty domain not allowed", identityproviderdom.ErrInvalidConfig)
		}
		if len(domain) > 255 {
			return fmt.Errorf("%w: domain too long (max 255 chars)", identityproviderdom.ErrInvalidConfig)
		}
		if strings.Contains(domain, "*") {
			return fmt.Errorf("%w: wildcards not allowed in domain", identityproviderdom.ErrInvalidConfig)
		}
		if strings.ContainsAny(domain, " \t\n\r") {
			return fmt.Errorf("%w: domain contains whitespace", identityproviderdom.ErrInvalidConfig)
		}
	}
	return nil
}

// SetLimits wires the organization's limits: creating another connection is
// refused at the sso_connections limit. Unset (tests): no cap.
func (s *SSOService) SetLimits(c limits.Checker) { s.limits = c }

// requireRoomForConnection refuses creating one more SAML or OIDC connection
// when the organization is at its sso_connections limit (fail-closed on a
// read error). Changing or deleting a connection, signing in through one and
// requiring SSO are never limited, so lowering the limit cannot lock members
// out. With no limit source the organization is unlimited.
func (s *SSOService) requireRoomForConnection(ctx context.Context, tenantID shared.ID) error {
	if s == nil || s.limits == nil {
		return nil
	}
	return s.limits.Check(ctx, tenantID, limits.SSOConnections, 1)
}

// CreateProvider creates a new identity provider configuration for a tenant.
func (s *SSOService) CreateProvider(ctx context.Context, input CreateProviderInput) (*identityproviderdom.IdentityProvider, error) {
	tid, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid organization id", shared.ErrValidation)
	}
	if err := s.requireRoomForConnection(ctx, tid); err != nil {
		return nil, err
	}
	ip, err := s.BuildProvider(input)
	if err != nil {
		return nil, err
	}
	if err := s.ipRepo.Create(ctx, ip); err != nil {
		return nil, err
	}
	return ip, nil
}

// BuildProvider validates input and returns the identity provider it
// describes (client secret encrypted), without storing it.
func (s *SSOService) BuildProvider(input CreateProviderInput) (*identityproviderdom.IdentityProvider, error) {
	provider := identityproviderdom.Provider(input.Provider)
	if !provider.IsValid() {
		return nil, identityproviderdom.ErrInvalidProvider
	}

	// Validate default role (prevent setting "owner" via SSO auto-provision)
	if err := validateDefaultRole(input.DefaultRole); err != nil {
		return nil, err
	}

	// Validate tenant identifier to prevent SSRF
	if err := validateTenantIdentifier(provider, input.TenantIdentifier); err != nil {
		return nil, err
	}

	// Validate scopes
	if err := validateScopes(input.Scopes); err != nil {
		return nil, err
	}

	// Validate allowed domains
	if err := validateAllowedDomains(input.AllowedDomains); err != nil {
		return nil, err
	}

	secretExpiresOn, err := parseSecretExpiry(input.ClientSecretExpiresOn)
	if err != nil {
		return nil, err
	}

	// Encrypt client secret
	encryptedSecret, err := s.encryptor.EncryptString(input.ClientSecret)
	if err != nil {
		return nil, fmt.Errorf("encrypt client secret: %w", err)
	}

	ip := identityproviderdom.New(
		shared.NewID().String(),
		input.TenantID,
		provider,
		input.DisplayName,
		input.ClientID,
		encryptedSecret,
	)

	if input.IssuerURL != "" {
		ip.SetIssuerURL(input.IssuerURL)
	}
	if input.TenantIdentifier != "" {
		ip.SetTenantIdentifier(input.TenantIdentifier)
	}
	if input.DirectoryDomain != "" {
		ip.SetMetadata(withDirectoryDomain(ip.Metadata(), input.DirectoryDomain))
	}
	if len(input.Scopes) > 0 {
		ip.SetScopes(input.Scopes)
	}
	if len(input.AllowedDomains) > 0 {
		ip.SetAllowedDomains(input.AllowedDomains)
	}
	ip.SetClientSecretExpiresOn(secretExpiresOn)
	ip.SetAutoProvision(input.AutoProvision)
	if input.DefaultRole != "" {
		ip.SetDefaultRole(input.DefaultRole)
	}
	if input.CreatedBy != "" {
		ip.SetCreatedBy(input.CreatedBy)
	}
	return ip, nil
}

// UpdateProviderInput is the input for updating an identity provider config.
type UpdateProviderInput struct {
	ID               string
	TenantID         string // For authorization check
	DisplayName      *string
	ClientID         *string
	ClientSecret     *string // Plaintext - will be encrypted if provided
	IssuerURL        *string
	TenantIdentifier *string
	// DirectoryDomain: see CreateProviderInput. Nil with another
	// TenantIdentifier clears it.
	DirectoryDomain *string
	// ClientSecretExpiresOn is a day (2006-01-02), empty to clear it. Nil with
	// a new client secret clears it too: the old day was the old secret's.
	ClientSecretExpiresOn *string
	Scopes                []string
	AllowedDomains        []string
	AutoProvision         *bool
	DefaultRole           *string
	IsActive              *bool
}

// UpdateProvider updates an identity provider configuration.
func (s *SSOService) UpdateProvider(ctx context.Context, input UpdateProviderInput) (*identityproviderdom.IdentityProvider, error) {
	ip, err := s.BuildProviderUpdate(ctx, input)
	if err != nil {
		return nil, err
	}
	if err := s.ipRepo.Update(ctx, ip); err != nil {
		return nil, err
	}
	return ip, nil
}

// sameIssuer compares two issuer URLs ignoring case and a trailing slash.
func sameIssuer(a, b string) bool {
	norm := func(s string) string { return strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), "/") }
	return norm(a) == norm(b)
}

// BuildProviderUpdate validates input and returns the tenant's identity
// provider with the update applied, without storing it.
func (s *SSOService) BuildProviderUpdate(ctx context.Context, input UpdateProviderInput) (*identityproviderdom.IdentityProvider, error) {
	if _, err := shared.IDFromString(input.TenantID); err != nil {
		return nil, fmt.Errorf("%w: invalid organization id", shared.ErrValidation)
	}
	ip, err := s.ipRepo.GetByID(ctx, input.TenantID, input.ID)
	if err != nil {
		return nil, err
	}

	// Validate default role if being updated
	if input.DefaultRole != nil {
		if err := validateDefaultRole(*input.DefaultRole); err != nil {
			return nil, err
		}
	}

	// Validate tenant identifier if being updated
	if input.TenantIdentifier != nil {
		if err := validateTenantIdentifier(ip.Provider(), *input.TenantIdentifier); err != nil {
			return nil, err
		}
	}

	// Validate allowed domains if being updated
	if input.AllowedDomains != nil {
		if err := validateAllowedDomains(input.AllowedDomains); err != nil {
			return nil, err
		}
	}

	// Validate scopes if being updated
	if input.Scopes != nil {
		if err := validateScopes(input.Scopes); err != nil {
			return nil, err
		}
	}

	// The client secret is sent to the issuer's token endpoint at every
	// sign-in: pointing the provider at another issuer (or another Entra
	// directory) needs the secret to be entered again, never inherited.
	if ip.ClientSecretEncrypted() != "" && (input.ClientSecret == nil || *input.ClientSecret == "") {
		moved := input.IssuerURL != nil && !sameIssuer(*input.IssuerURL, ip.IssuerURL())
		if input.TenantIdentifier != nil && !strings.EqualFold(strings.TrimSpace(*input.TenantIdentifier), strings.TrimSpace(ip.TenantIdentifier())) {
			moved = true
		}
		if moved {
			return nil, ErrSSOSecretNeededForMove
		}
	}

	if input.DisplayName != nil {
		ip.SetDisplayName(*input.DisplayName)
	}
	if input.ClientID != nil {
		ip.SetClientID(*input.ClientID)
	}
	// An empty secret field keeps the stored one.
	if input.ClientSecret != nil && *input.ClientSecret != "" {
		encryptedSecret, encErr := s.encryptor.EncryptString(*input.ClientSecret)
		if encErr != nil {
			return nil, fmt.Errorf("encrypt client secret: %w", encErr)
		}
		ip.SetClientSecretEncrypted(encryptedSecret)
	}
	if input.ClientSecretExpiresOn != nil {
		day, derr := parseSecretExpiry(*input.ClientSecretExpiresOn)
		if derr != nil {
			return nil, derr
		}
		ip.SetClientSecretExpiresOn(day)
	} else if input.ClientSecret != nil && *input.ClientSecret != "" {
		ip.SetClientSecretExpiresOn(nil)
	}
	if input.IssuerURL != nil {
		ip.SetIssuerURL(*input.IssuerURL)
	}
	if input.DirectoryDomain != nil {
		ip.SetMetadata(withDirectoryDomain(ip.Metadata(), *input.DirectoryDomain))
	} else if input.TenantIdentifier != nil && !strings.EqualFold(*input.TenantIdentifier, ip.TenantIdentifier()) {
		ip.SetMetadata(withDirectoryDomain(ip.Metadata(), ""))
	}
	if input.TenantIdentifier != nil {
		ip.SetTenantIdentifier(*input.TenantIdentifier)
	}
	if input.Scopes != nil {
		ip.SetScopes(input.Scopes)
	}
	if input.AllowedDomains != nil {
		ip.SetAllowedDomains(input.AllowedDomains)
	}
	if input.AutoProvision != nil {
		ip.SetAutoProvision(*input.AutoProvision)
	}
	if input.DefaultRole != nil {
		ip.SetDefaultRole(*input.DefaultRole)
	}
	if input.IsActive != nil {
		ip.SetActive(*input.IsActive)
	}
	return ip, nil
}

// GetProvider retrieves a provider configuration by ID.
func (s *SSOService) GetProvider(ctx context.Context, tenantID, id string) (*identityproviderdom.IdentityProvider, error) {
	return s.ipRepo.GetByID(ctx, tenantID, id)
}

// GetProviderByType returns the tenant's identity provider of one type (a
// tenant has at most one per type).
func (s *SSOService) GetProviderByType(ctx context.Context, tenantID, provider string) (*identityproviderdom.IdentityProvider, error) {
	return s.ipRepo.GetByTenantAndProvider(ctx, tenantID, identityproviderdom.Provider(provider))
}

// ListProviders lists all identity provider configurations for a tenant.
func (s *SSOService) ListProviders(ctx context.Context, tenantID string) ([]*identityproviderdom.IdentityProvider, error) {
	return s.ipRepo.ListByTenant(ctx, tenantID)
}

// ClientSecretUnreadable reports whether the stored client secret cannot be
// decrypted: nobody can sign in through the provider until it is entered again.
// It is false when no secret is stored.
func (s *SSOService) ClientSecretUnreadable(ip *identityproviderdom.IdentityProvider) bool {
	stored := ip.ClientSecretEncrypted()
	if stored == "" {
		return false
	}
	_, err := s.encryptor.DecryptString(stored)
	return err != nil
}

// DeleteProvider deletes an identity provider configuration.
func (s *SSOService) DeleteProvider(ctx context.Context, tenantID, id string) error {
	// Verify provider exists and belongs to tenant (tenant isolation enforced at query level)
	if _, err := s.ipRepo.GetByID(ctx, tenantID, id); err != nil {
		return err
	}

	return s.ipRepo.Delete(ctx, tenantID, id)
}
