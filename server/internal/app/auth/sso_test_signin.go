package auth

// OIDC test sign-in: a platform administrator proves that an identity
// provider's values work before saving them (design:
// server/docs/architecture/sso-authentication.md, "Test sign-in").
//
// The console sends the values in its form and gets a one-time token to post
// to the app. The token starts an authorization request with those values; the
// app's callback hands the answer back here, where it passes every check of a
// sign-in (redeemWithProvider) and stops. A test never creates a session, a
// user, a membership or an identity link, and changes no configuration.
//
// Threat model:
//   - A test state is not a sign-in state: it has its own form and its own
//     records, so neither callback accepts the other's.
//   - The state is single use and bound to the browser that opened the test.
//   - A stored client secret goes only to the directory or organization
//     address it was stored for (testSecret).
//   - A result belongs to one administrator in one organization, and carries
//     no token, code, secret or text from the provider.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	ssoTestLinkPrefix   = "sso_test:link:"
	ssoTestStateKey     = "sso_test:state:"
	ssoTestResultPrefix = "sso_test:result:"
	// SSOTestStatePrefix starts the state of every test. A sign-in state
	// starts with a 32-character handle, so the two never meet, and the app's
	// callback can tell them apart.
	SSOTestStatePrefix = "test."
	// ssoTestAppPath is where the app opens a test.
	ssoTestAppPath = "/auth/sso/test/"
)

// Test statuses, reasons and details: a fixed list. The console turns each
// into one sentence naming the setting to change.
const (
	SSOTestPending = "pending"
	SSOTestPassed  = "passed"
	SSOTestFailed  = "failed"

	SSOTestReasonProviderRefused  = "provider_refused"   // the provider answered the sign-in with an error
	SSOTestReasonClientRefused    = "client_refused"     // wrong client ID or secret
	SSOTestReasonExchangeFailed   = "exchange_failed"    // the code could not be redeemed
	SSOTestReasonInvalidToken     = "invalid_token"      // the id_token failed a check (see the detail)
	SSOTestReasonEmailUnverified  = "email_unverified"   // the provider does not vouch for the e-mail
	SSOTestReasonNoEmail          = "no_email"           // no e-mail address was sent
	SSOTestReasonProfileFailed    = "profile_failed"     // the userinfo endpoint refused
	SSOTestReasonDomainNotAllowed = "domain_not_allowed" // the account's domain is not admitted
	SSOTestReasonOtherBrowser     = "other_browser"      // finished in a browser that did not start it
	SSOTestReasonInternal         = "internal"

	SSOTestDetailSignature = "signature"
	SSOTestDetailIssuer    = "issuer"
	SSOTestDetailAudience  = "audience"
	SSOTestDetailNonce     = "nonce"
	SSOTestDetailExpired   = "expired"
	SSOTestDetailMissing   = "missing"
	SSOTestDetailOther     = "other"
)

var (
	// ErrSSOTestLinkInvalid is a test token or state that is unknown, used,
	// expired or for another provider.
	ErrSSOTestLinkInvalid = fmt.Errorf("%w: the sign-in test link is not valid", shared.ErrValidation)
	// ErrSSOTestNotFound is a result that is unknown, expired, or belongs to
	// another organization or administrator (the same answer for each).
	ErrSSOTestNotFound = fmt.Errorf("%w: sign-in test not found", shared.ErrNotFound)
	// ErrSSOTestSecretNeeded is a test without a client secret where none is
	// stored for the same provider and address.
	ErrSSOTestSecretNeeded = fmt.Errorf("%w: enter the client secret to test", shared.ErrValidation)
)

// tokenEndpointError is a refusal of the provider's token endpoint. code is
// one of the standard OAuth error codes, "" for anything else.
type tokenEndpointError struct {
	code  string
	cause error
}

func (e *tokenEndpointError) Error() string {
	if e.code == "" {
		return "token exchange failed: " + e.cause.Error()
	}
	return "token exchange failed (" + e.code + "): " + e.cause.Error()
}

func (e *tokenEndpointError) Unwrap() error { return e.cause }

// oauthErrorCodes are the codes of RFC 6749 (4.1.2.1, 5.2) and OpenID Connect
// Core (3.1.2.6). Any other text of a provider is never repeated.
var oauthErrorCodes = []string{
	"access_denied", "consent_required", "interaction_required", "invalid_client", "invalid_grant",
	"invalid_request", "invalid_scope", "login_required", "server_error", "temporarily_unavailable",
	"unauthorized_client", "unsupported_grant_type", "unsupported_response_type",
}

func knownOAuthError(code string) string {
	if slices.Contains(oauthErrorCodes, code) {
		return code
	}
	return ""
}

func oauthErrorCode(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	return knownOAuthError(e.Error)
}

// SetTestStore wires the shared store for test records.
func (s *SSOService) SetTestStore(store SAMLTestStore) {
	if store != nil {
		s.tests = store
	}
}

// SSOTestInput is the provider configuration to test, as in the form.
type SSOTestInput struct {
	Provider string
	ClientID string
	// ClientSecret may be empty when the organization has this provider saved
	// with the same TenantIdentifier: the stored secret is used then.
	ClientSecret     string
	TenantIdentifier string
	AllowedDomains   []string
}

// SSOTestStart is a started test: the app address the popup posts the one-time
// token to (never in a URL) and the id to read the result with.
type SSOTestStart struct {
	TestID    string    `json:"test_id"`
	URL       string    `json:"url"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SSOTestAuthorization sends the browser to the provider. BrowserBinding stays
// in an HttpOnly cookie of that browser.
type SSOTestAuthorization struct {
	AuthorizationURL string `json:"authorization_url"`
	BrowserBinding   string `json:"browser_binding"`
}

// SSOTestCallback is what the provider sent back to the app.
type SSOTestCallback struct {
	Provider       string
	State          string
	Code           string
	Error          string
	BrowserBinding string
}

// SSOTestResult is what the administrator sees: who signed in, or why not.
type SSOTestResult struct {
	TestID         string     `json:"test_id"`
	Status         string     `json:"status"`
	Reason         string     `json:"reason,omitempty"`
	Detail         string     `json:"detail,omitempty"`
	Email          string     `json:"email,omitempty"`
	Name           string     `json:"name,omitempty"`
	Domain         string     `json:"domain,omitempty"`
	DomainVerified *bool      `json:"domain_verified,omitempty"`
	CheckedAt      *time.Time `json:"checked_at,omitempty"`
}

var errSSOTestNotBuilt = errors.New("not built")

// StartProviderTest validates the values and returns a one-time token bound to
// the organization and the administrator. appURL is the app's public address.
func (s *SSOService) StartProviderTest(ctx context.Context, tenantID shared.ID, requesterID, appURL string, in SSOTestInput) (*SSOTestStart, error) {
	return nil, errSSOTestNotBuilt
}

// BeginProviderTest consumes a test token and returns the provider's
// authorization address and the secret that binds the answer to this browser.
func (s *SSOService) BeginProviderTest(ctx context.Context, provider, token string) (*SSOTestAuthorization, error) {
	return nil, errSSOTestNotBuilt
}

// CompleteProviderTest finishes a test with the provider's answer and records
// the result. It never signs anyone in.
func (s *SSOService) CompleteProviderTest(ctx context.Context, in SSOTestCallback) error {
	return errSSOTestNotBuilt
}

// ProviderTestResult returns a result to the administrator who started the
// test, in the same organization; anything else reads as not found.
func (s *SSOService) ProviderTestResult(ctx context.Context, tenantID shared.ID, requesterID, testID string) (*SSOTestResult, error) {
	return nil, errSSOTestNotBuilt
}

var _ = []any{ssoTestLinkPrefix, ssoTestStateKey, ssoTestResultPrefix, ssoTestAppPath, strings.TrimSpace, identityproviderdom.ErrNotFound}
