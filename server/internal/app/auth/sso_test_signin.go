package auth

// OIDC test sign-in: a platform administrator proves that an identity
// provider's values work before saving them (design:
// server/docs/architecture/sso-authentication.md, "Test sign-in").
//
// The console sends the values in its form and gets a one-time token to post
// to the app's address. The token starts an authorization request with those
// values; the app's callback sends the browser back here with the answer, which
// passes every check of a sign-in (redeemWithProvider) and stops. A test never creates a session, a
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
	// SSOTestTTL bounds an opened test, like the token that opens it.
	SSOTestTTL = samlTestLinkTTL
	// SSOTestPath is where a test opens, on the app's address.
	SSOTestPath = "/api/v1/auth/sso-test/"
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
	SSOTestDetailMalformed = "malformed"
	SSOTestDetailOther     = "other"
	// Which part of a refused client was not accepted.
	SSOTestDetailSecret = "secret"
	SSOTestDetailApp    = "app"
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
// one of the standard OAuth error codes, "" for anything else; detail says which
// part of the client was refused, when the provider's error number does.
type tokenEndpointError struct {
	code   string
	detail string
	cause  error
}

// refusedClientDetail reads the error number of Microsoft that says whether the
// secret or the application was not accepted. None of the provider's text is
// kept.
func refusedClientDetail(body []byte) string {
	var e struct {
		Description string `json:"error_description"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	switch number, _, _ := strings.Cut(e.Description, ":"); number {
	case "AADSTS7000215":
		return SSOTestDetailSecret
	case "AADSTS700016":
		return SSOTestDetailApp
	default:
		return ""
	}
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
	AuthorizationURL string
	BrowserBinding   string
}

// SSOTestCallback is what the provider sent back.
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

// ssoTestRecord is the stored link, then request, of one test. The client
// secret is encrypted; the browser binding is a hash.
type ssoTestRecord struct {
	TestID          string   `json:"test_id"`
	TenantID        string   `json:"tenant_id"`
	RequesterID     string   `json:"requester_id"`
	Provider        string   `json:"provider"`
	ClientID        string   `json:"client_id"`
	SecretEncrypted string   `json:"secret_encrypted"`
	Directory       string   `json:"tenant_identifier"`
	Scopes          []string `json:"scopes"`
	AllowedDomains  []string `json:"allowed_domains"`
	RedirectURI     string   `json:"redirect_uri"`
	Nonce           string   `json:"nonce,omitempty"`
	CodeVerifier    string   `json:"code_verifier,omitempty"`
	BindingHash     string   `json:"binding_hash,omitempty"`
	// DraftID and DraftRevision name the stored setup under test
	// (sso_draft_test_signin.go); empty for values that were typed.
	DraftID       string `json:"draft_id,omitempty"`
	DraftRevision int    `json:"draft_revision,omitempty"`
}

// ssoStoredResult is a result with its owner, so only the administrator who
// started the test, in that organization, can read it.
type ssoStoredResult struct {
	TenantID    string        `json:"tenant_id"`
	RequesterID string        `json:"requester_id"`
	DraftID     string        `json:"draft_id,omitempty"`
	Result      SSOTestResult `json:"result"`
}

// StartProviderTest validates the values and returns a one-time token bound to
// the organization and the administrator. appURL is the app's public address.
func (s *SSOService) StartProviderTest(ctx context.Context, tenantID shared.ID, requesterID, appURL string, in SSOTestInput) (*SSOTestStart, error) {
	if strings.TrimSpace(requesterID) == "" {
		return nil, ErrSSOTestNotFound
	}
	if _, err := s.tenantRepo.GetByID(ctx, tenantID); err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return nil, ErrSSOTestNotFound
		}
		return nil, fmt.Errorf("get organization: %w", err)
	}
	provider := identityproviderdom.Provider(in.Provider)
	in.ClientID, in.TenantIdentifier = strings.TrimSpace(in.ClientID), strings.TrimSpace(in.TenantIdentifier)
	if err := validateSSOTestInput(provider, in); err != nil {
		return nil, err
	}
	app := strings.TrimRight(appURL, "/")
	redirectURI := app + "/auth/sso/callback/" + in.Provider
	if err := s.validateRedirectURI(redirectURI); err != nil {
		return nil, err
	}
	secret, scopes, err := s.testSecret(ctx, tenantID, provider, in)
	if err != nil {
		return nil, err
	}

	return s.openProviderTest(ctx, app, ssoTestRecord{
		TenantID: tenantID.String(), RequesterID: requesterID, Provider: in.Provider,
		ClientID: in.ClientID, SecretEncrypted: secret, Directory: in.TenantIdentifier,
		Scopes: scopes, AllowedDomains: in.AllowedDomains, RedirectURI: redirectURI,
	})
}

// openProviderTest stores the values under a one-time token and marks the test
// as waiting.
func (s *SSOService) openProviderTest(ctx context.Context, app string, rec ssoTestRecord) (*SSOTestStart, error) {
	testID, err := randomToken(16)
	if err != nil {
		return nil, err
	}
	token, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	rec.TestID = testID
	if err := putTestJSON(ctx, s.tests, ssoTestLinkPrefix+hashTestToken(token), rec, samlTestLinkTTL); err != nil {
		return nil, err
	}
	if err := s.putTestResult(ctx, rec, SSOTestResult{Status: SSOTestPending}); err != nil {
		return nil, err
	}
	return &SSOTestStart{TestID: testID, URL: app + SSOTestPath + rec.Provider, Token: token,
		ExpiresAt: time.Now().Add(samlTestLinkTTL).UTC()}, nil
}

// validateSSOTestInput applies the rules of saving a provider, and needs what
// a sign-in needs.
func validateSSOTestInput(provider identityproviderdom.Provider, in SSOTestInput) error {
	if !provider.IsValid() {
		return identityproviderdom.ErrInvalidProvider
	}
	if in.ClientID == "" || len(in.ClientID) > 500 || len(in.ClientSecret) > 1000 {
		return fmt.Errorf("%w: a client ID is required", identityproviderdom.ErrInvalidConfig)
	}
	if err := validateTenantIdentifier(provider, in.TenantIdentifier); err != nil {
		return err
	}
	if provider == identityproviderdom.ProviderOkta && in.TenantIdentifier == "" {
		return fmt.Errorf("%w: the organization URL is required", identityproviderdom.ErrInvalidConfig)
	}
	return validateAllowedDomains(in.AllowedDomains)
}

// testSecret is the encrypted client secret of a test, and its scopes: the
// secret in the form, or else the stored one of this organization, and that
// only for the directory or organization address it was stored for.
func (s *SSOService) testSecret(ctx context.Context, tenantID shared.ID, provider identityproviderdom.Provider, in SSOTestInput) (string, []string, error) {
	scopes := identityproviderdom.DefaultScopes(provider)
	saved, err := s.ipRepo.GetByTenantAndProvider(ctx, tenantID.String(), provider)
	if err != nil && !errors.Is(err, identityproviderdom.ErrNotFound) {
		return "", nil, fmt.Errorf("get provider: %w", err)
	}
	if err == nil {
		scopes = saved.Scopes()
	}
	scopes = withOpenIDScope(identityproviderdom.RequestScopes(provider, scopes))
	if in.ClientSecret != "" {
		enc, eerr := s.encryptor.EncryptString(in.ClientSecret)
		if eerr != nil {
			return "", nil, fmt.Errorf("encrypt client secret: %w", eerr)
		}
		return enc, scopes, nil
	}
	if err != nil || saved.ClientSecretEncrypted() == "" || !strings.EqualFold(strings.TrimSpace(saved.TenantIdentifier()), in.TenantIdentifier) {
		return "", nil, ErrSSOTestSecretNeeded
	}
	return saved.ClientSecretEncrypted(), scopes, nil
}

// BeginProviderTest consumes a test token and returns the provider's
// authorization address and the secret that binds the answer to this browser.
func (s *SSOService) BeginProviderTest(ctx context.Context, provider, token string) (*SSOTestAuthorization, error) {
	if token == "" {
		return nil, ErrSSOTestLinkInvalid
	}
	var rec ssoTestRecord
	ok, err := takeTestJSON(ctx, s.tests, ssoTestLinkPrefix+hashTestToken(token), &rec)
	if err != nil {
		return nil, err
	}
	if !ok || rec.Provider != provider {
		return nil, ErrSSOTestLinkInvalid
	}
	handle, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	if rec.Nonce, err = randomToken(24); err != nil {
		return nil, err
	}
	binding, err := newBrowserBinding()
	if err != nil {
		return nil, err
	}
	verifier, challenge, err := generatePKCE()
	if err != nil {
		return nil, err
	}
	rec.CodeVerifier, rec.BindingHash = verifier, hashBinding(binding)
	state := SSOTestStatePrefix + handle
	authURL, err := providerAuthorizationURL(rec.resolved(""), rec.RedirectURI, state, rec.Nonce, challenge, false)
	if err != nil {
		return nil, err
	}
	if err := putTestJSON(ctx, s.tests, ssoTestStateKey+hashTestToken(state), rec, samlTestLinkTTL); err != nil {
		return nil, err
	}
	return &SSOTestAuthorization{AuthorizationURL: authURL, BrowserBinding: binding}, nil
}

// resolved is the tested configuration as a sign-in resolves a saved one. It
// admits nobody new. A draft has no typed workspace domain: any Workspace
// account passes its test, and that account's domain is what is stored.
func (rec ssoTestRecord) resolved(secret string) *resolvedProvider {
	return &resolvedProvider{
		provider: identityproviderdom.Provider(rec.Provider), clientID: rec.ClientID, clientSecret: secret,
		tenantIdentifier: rec.Directory, scopes: rec.Scopes, allowedDomains: rec.AllowedDomains, source: "test",
		anyWorkspace: rec.DraftID != "",
	}
}

// CompleteProviderTest finishes a test with the provider's answer and records
// the result. It never signs anyone in.
func (s *SSOService) CompleteProviderTest(ctx context.Context, in SSOTestCallback) error {
	if !strings.HasPrefix(in.State, SSOTestStatePrefix) {
		return ErrSSOTestLinkInvalid
	}
	var rec ssoTestRecord
	ok, err := takeTestJSON(ctx, s.tests, ssoTestStateKey+hashTestToken(in.State), &rec)
	if err != nil {
		return err
	}
	if !ok || rec.Provider != in.Provider {
		return ErrSSOTestLinkInvalid
	}
	res, workspace := s.runProviderTest(ctx, rec, in)
	now := time.Now().UTC()
	res.CheckedAt = &now
	if rec.DraftID != "" {
		res = s.recordDraftTest(ctx, rec, res, workspace)
	}
	s.logger.Info("identity provider sign-in test finished", "provider", rec.Provider, "tenant_id", rec.TenantID,
		"status", res.Status, "reason", res.Reason, "detail", res.Detail)
	return s.putTestResult(ctx, rec, res)
}

// runProviderTest runs the checks of a sign-in on the tested values and stops
// before anything is read from or written to accounts.
// workspace is the Google Workspace of the account that passed.
func (s *SSOService) runProviderTest(ctx context.Context, rec ssoTestRecord, in SSOTestCallback) (res SSOTestResult, workspace string) {
	failed := func(reason, detail string) (SSOTestResult, string) {
		return SSOTestResult{Status: SSOTestFailed, Reason: reason, Detail: detail}, ""
	}
	if !bindingMatches(in.BrowserBinding, rec.BindingHash) {
		return failed(SSOTestReasonOtherBrowser, "")
	}
	if in.Error != "" || in.Code == "" {
		detail := knownOAuthError(in.Error)
		if detail == "" {
			detail = SSOTestDetailOther
		}
		return failed(SSOTestReasonProviderRefused, detail)
	}
	tenantID, err := shared.IDFromString(rec.TenantID)
	if err != nil {
		return failed(SSOTestReasonInternal, "")
	}
	t, err := s.tenantRepo.GetByID(ctx, tenantID)
	if err != nil {
		return failed(SSOTestReasonInternal, "")
	}
	secret, err := s.encryptor.DecryptString(rec.SecretEncrypted)
	if err != nil {
		return failed(SSOTestReasonInternal, "")
	}
	got, err := s.redeemWithProvider(ctx, t, rec.resolved(secret), ssoState{
		org: t.Slug(), provider: rec.Provider, nonce: rec.Nonce, codeVerifier: rec.CodeVerifier, redirectURI: rec.RedirectURI,
	}, in.Code, rec.RedirectURI)
	if err != nil {
		return failed(ssoTestReasonOf(err))
	}
	res = SSOTestResult{Status: SSOTestPassed, Email: got.info.Email, Name: got.info.Name}
	if at := strings.LastIndex(res.Email, "@"); at >= 0 {
		res.Domain = strings.ToLower(res.Email[at+1:])
	}
	if res.Domain != "" && s.domainVerifier != nil {
		if v, verr := s.domainVerifier.IsVerifiedDomain(ctx, rec.TenantID, res.Domain); verr == nil {
			res.DomainVerified = &v
		}
	}
	if got.rp.provider == identityproviderdom.ProviderGoogleWorkspace {
		workspace = strings.ToLower(strings.TrimSpace(got.claims.HD))
	}
	return res, workspace
}

// ssoTestReasonOf names the reason and detail of a refused redemption.
func ssoTestReasonOf(err error) (reason, detail string) {
	var refused *tokenEndpointError
	switch {
	case errors.As(err, &refused) && (refused.code == "invalid_client" || refused.code == "unauthorized_client"):
		return SSOTestReasonClientRefused, refused.detail
	case errors.Is(err, ErrSSOExchangeFailed):
		return SSOTestReasonExchangeFailed, ""
	case errors.Is(err, ErrEmailUnverifiedAtIDP):
		return SSOTestReasonEmailUnverified, ""
	case errors.Is(err, ErrSSONoEmail):
		return SSOTestReasonNoEmail, ""
	case errors.Is(err, ErrSSOInvalidIDToken):
		var token *federatedRefusal
		if errors.As(err, &token) {
			err = token.cause
		}
		return SSOTestReasonInvalidToken, ssoTestTokenDetail(err)
	case errors.Is(err, ErrSSOUserInfoFailed):
		return SSOTestReasonProfileFailed, ""
	case errors.Is(err, ErrSSODomainNotAllowed):
		return SSOTestReasonDomainNotAllowed, ""
	default:
		return SSOTestReasonInternal, ""
	}
}

// ssoTestTokenDetail names the id_token check that failed, by the words the
// verifier's errors use.
func ssoTestTokenDetail(err error) string {
	m := strings.ToLower(err.Error())
	for _, d := range []struct {
		detail string
		words  []string
	}{
		{SSOTestDetailMissing, []string{"no id_token", "empty id_token"}},
		{SSOTestDetailNonce, []string{"nonce"}},
		{SSOTestDetailAudience, []string{"audience", "azp", "aud claim"}},
		{SSOTestDetailIssuer, []string{"issuer", "tenant mismatch", "tid claim", "iss claim"}},
		{SSOTestDetailExpired, []string{"expired", "not valid yet", "used before issued"}},
		{SSOTestDetailSignature, []string{"signature", "unverifiable", "jwks", "key", "unsupported alg"}},
		{SSOTestDetailMalformed, []string{"malformed", "not a readable", "too large", "is missing", "required claim"}},
	} {
		for _, w := range d.words {
			if strings.Contains(m, w) {
				return d.detail
			}
		}
	}
	return SSOTestDetailOther
}

func (s *SSOService) putTestResult(ctx context.Context, rec ssoTestRecord, res SSOTestResult) error {
	res.TestID = rec.TestID
	return putTestJSON(ctx, s.tests, ssoTestResultPrefix+rec.TestID,
		ssoStoredResult{TenantID: rec.TenantID, RequesterID: rec.RequesterID, DraftID: rec.DraftID, Result: res},
		samlTestResultTTL)
}

// ProviderTestResult returns a result to the administrator who started the
// test, in the same organization; anything else reads as not found.
func (s *SSOService) ProviderTestResult(ctx context.Context, tenantID shared.ID, requesterID, testID string) (*SSOTestResult, error) {
	stored, err := s.storedTestResult(ctx, tenantID, requesterID, testID)
	if err != nil {
		return nil, err
	}
	return &stored.Result, nil
}

// DraftTestResult is ProviderTestResult for a test of a stored draft, and says
// which draft. A test of typed values is not found here.
func (s *SSOService) DraftTestResult(ctx context.Context, tenantID shared.ID, requesterID, testID string) (*SSOTestResult, shared.ID, error) {
	stored, err := s.storedTestResult(ctx, tenantID, requesterID, testID)
	if err != nil {
		return nil, shared.ID{}, err
	}
	draftID, err := shared.IDFromString(stored.DraftID)
	if err != nil {
		return nil, shared.ID{}, ErrSSOTestNotFound
	}
	return &stored.Result, draftID, nil
}

func (s *SSOService) storedTestResult(ctx context.Context, tenantID shared.ID, requesterID, testID string) (*ssoStoredResult, error) {
	if !isTestID(testID) || requesterID == "" {
		return nil, ErrSSOTestNotFound
	}
	raw, ok, err := s.tests.Get(ctx, ssoTestResultPrefix+testID)
	if err != nil {
		return nil, fmt.Errorf("sign-in test store: %w", err)
	}
	var stored ssoStoredResult
	if !ok || json.Unmarshal([]byte(raw), &stored) != nil ||
		stored.TenantID != tenantID.String() || stored.RequesterID != requesterID {
		return nil, ErrSSOTestNotFound
	}
	return &stored, nil
}
