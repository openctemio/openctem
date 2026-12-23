package auth

// SAML test sign-in: a platform administrator proves a SAML connection works
// before turning it on (design: server/docs/architecture/saml-sso.md, "Test
// sign-in").
//
// The console sends the identity provider values it is about to save (or
// none, to test the saved ones) and gets a one-time token to post to the app's
// public address. The token starts a normal SP-initiated request with those values;
// the ACS recognizes the request by its ID, runs every check a real sign-in
// runs (signature, issuer, audience, destination, InResponseTo, replay,
// Entra tenant agreement, stable subject) and records a result for the
// administrator. A test never creates a session, a user, a membership or an
// identity binding, and works while the connection is off or its change
// waits for an owner's approval.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/saml"

	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	// samlTestLinkTTL bounds the link and the request it starts.
	samlTestLinkTTL = 10 * time.Minute
	// samlTestResultTTL bounds how long the administrator can read a result.
	samlTestResultTTL     = 30 * time.Minute
	samlTestLinkPrefix    = "saml_test:link:"
	samlTestRequestPrefix = "saml_test:req:"
	samlTestResultPrefix  = "saml_test:result:"
)

// Test statuses and reasons. The console turns each reason into one sentence
// naming the setting to change.
const (
	SAMLTestPending = "pending"
	SAMLTestPassed  = "passed"
	SAMLTestFailed  = "failed"

	SAMLTestReasonInvalidResponse = "invalid_response"
	SAMLTestReasonNoEmail         = "no_email"
	SAMLTestReasonNoStableID      = "no_stable_id"
	SAMLTestReasonEntraMismatch   = "entra_mismatch"
	SAMLTestReasonInternal        = "internal"

	SAMLTestSubjectEntraObjectID = "entra_object_id"
	SAMLTestSubjectPersistent    = "persistent_name_id"

	// Which check refused an invalid response (a fixed list: no error
	// text leaves the server).
	SAMLTestDetailSignature   = "signature"
	SAMLTestDetailAudience    = "audience"
	SAMLTestDetailDestination = "destination"
	SAMLTestDetailExpired     = "expired"
	SAMLTestDetailRequest     = "request"
	SAMLTestDetailIssuer      = "issuer"
	SAMLTestDetailReplayed    = "replayed"
	SAMLTestDetailUnreadable  = "unreadable"
	SAMLTestDetailOther       = "other"
)

// samlTestDetailOf names the check behind a refusal from the strict parser
// or the library, by the words their errors use.
func samlTestDetailOf(err error) string {
	m := strings.ToLower(err.Error())
	switch {
	case strings.Contains(m, "already used"):
		return SAMLTestDetailReplayed
	case strings.Contains(m, "signature"), strings.Contains(m, "certificate"), strings.Contains(m, "sha-1"),
		strings.Contains(m, "unsigned"), strings.Contains(m, "not signed"):
		return SAMLTestDetailSignature
	case strings.Contains(m, "audience"):
		return SAMLTestDetailAudience
	case strings.Contains(m, "destination"), strings.Contains(m, "recipient"):
		return SAMLTestDetailDestination
	case strings.Contains(m, "expired"), strings.Contains(m, "notonorafter"), strings.Contains(m, "notbefore"),
		strings.Contains(m, "not yet valid"):
		return SAMLTestDetailExpired
	case strings.Contains(m, "inresponseto"), strings.Contains(m, "request id"):
		return SAMLTestDetailRequest
	case strings.Contains(m, "issuer"):
		return SAMLTestDetailIssuer
	case strings.Contains(m, "base64"), strings.Contains(m, "xml"):
		return SAMLTestDetailUnreadable
	default:
		return SAMLTestDetailOther
	}
}

var (
	// ErrSAMLTestLinkInvalid is a test link that is unknown, used, expired
	// or for another connection.
	ErrSAMLTestLinkInvalid = fmt.Errorf("%w: the sign-in test link is not valid", shared.ErrValidation)
	// ErrSAMLTestNotFound is a result that is unknown, expired, or belongs
	// to another organization or administrator (the same answer for each).
	ErrSAMLTestNotFound = fmt.Errorf("%w: sign-in test not found", shared.ErrNotFound)
	// ErrSAMLTestNoTrust is a test with no identity provider values given
	// and none saved.
	ErrSAMLTestNoTrust = fmt.Errorf("%w: add the identity provider's metadata before testing", shared.ErrValidation)
)

// SAMLTestStore keeps the short-lived test records: Redis in production so
// any replica can finish a test another one started; in process otherwise
// (single replica only, like the replay cache).
type SAMLTestStore interface {
	Set(ctx context.Context, key, value string, ttl time.Duration) error
	Get(ctx context.Context, key string) (string, bool, error)
	GetDel(ctx context.Context, key string) (string, bool, error)
}

// SetTestStore wires the shared store for test records.
func (s *SAMLService) SetTestStore(store SAMLTestStore) {
	if store != nil {
		s.tests = store
	}
}

// SAMLTestInput is the identity provider side to test. All empty tests the
// saved configuration.
type SAMLTestInput struct {
	IDPEntityID    string
	IDPSSOURL      string
	IDPCertificate string
}

// SAMLTestStart is a started test: the address the popup posts the one-time
// token to (the token never goes in a URL) and the id to read the result with.
type SAMLTestStart struct {
	TestID    string    `json:"test_id"`
	URL       string    `json:"url"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SAMLTestResult is what the administrator sees. It holds no assertion, no
// attribute dump and no token: who signed in, and whether it would work.
type SAMLTestResult struct {
	TestID string `json:"test_id"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// Detail names the check that refused an invalid response (one of the
	// SAMLTestDetail values), for the administrator only.
	Detail         string     `json:"detail,omitempty"`
	Email          string     `json:"email,omitempty"`
	Name           string     `json:"name,omitempty"`
	Domain         string     `json:"domain,omitempty"`
	DomainVerified *bool      `json:"domain_verified,omitempty"`
	StableSubject  string     `json:"stable_subject,omitempty"`
	CheckedAt      *time.Time `json:"checked_at,omitempty"`
}

// samlTestRecord is the stored link/request state.
type samlTestRecord struct {
	TestID        string `json:"test_id"`
	TenantID      string `json:"tenant_id"`
	ConnectionKey string `json:"connection_key"`
	RequesterID   string `json:"requester_id"`
	EntityID      string `json:"entity_id"`
	SSOURL        string `json:"sso_url"`
	Certificate   string `json:"certificate"`
	RequestID     string `json:"request_id,omitempty"`
}

// samlStoredResult is a result with its owner, so only the administrator who
// started the test, in that organization, can read it.
type samlStoredResult struct {
	TenantID    string         `json:"tenant_id"`
	RequesterID string         `json:"requester_id"`
	Result      SAMLTestResult `json:"result"`
}

// StartTest validates the identity provider values (or takes the saved ones),
// stores a one-time token bound to the organization's SAML address and the
// requesting administrator, and returns it with the result id.
func (s *SAMLService) StartTest(ctx context.Context, tenantID shared.ID, requesterID, baseURL string,
	in SAMLTestInput) (*SAMLTestStart, error) {
	if strings.TrimSpace(requesterID) == "" {
		return nil, ErrSAMLTestNotFound
	}
	if _, err := s.tenantRepo.GetByID(ctx, tenantID); err != nil {
		return nil, ErrSAMLTenantNotFound
	}
	key, saved, err := s.addressKey(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	rec := samlTestRecord{
		TenantID: tenantID.String(), ConnectionKey: key, RequesterID: requesterID,
		EntityID: strings.TrimSpace(in.IDPEntityID), SSOURL: strings.TrimSpace(in.IDPSSOURL),
		Certificate: strings.TrimSpace(in.IDPCertificate),
	}
	if rec.EntityID == "" && rec.SSOURL == "" && rec.Certificate == "" {
		if saved == nil || saved.IDPEntityID() == "" || saved.IDPSSOURL() == "" || saved.IDPCertificate() == "" {
			return nil, ErrSAMLTestNoTrust
		}
		rec.EntityID, rec.SSOURL, rec.Certificate = saved.IDPEntityID(), saved.IDPSSOURL(), saved.IDPCertificate()
	}
	if err := validateSAMLTestTrust(rec); err != nil {
		return nil, err
	}

	testID, err := randomToken(16)
	if err != nil {
		return nil, err
	}
	token, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	rec.TestID = testID
	if err := s.putJSON(ctx, samlTestLinkPrefix+hashTestToken(token), rec, samlTestLinkTTL); err != nil {
		return nil, err
	}
	pending := samlStoredResult{TenantID: rec.TenantID, RequesterID: requesterID,
		Result: SAMLTestResult{TestID: testID, Status: SAMLTestPending}}
	if err := s.putJSON(ctx, samlTestResultPrefix+testID, pending, samlTestResultTTL); err != nil {
		return nil, err
	}
	u := strings.TrimRight(baseURL, "/") + "/api/v1/auth/saml/" + url.PathEscape(key) + "/test"
	return &SAMLTestStart{TestID: testID, URL: u, Token: token, ExpiresAt: time.Now().Add(samlTestLinkTTL).UTC()}, nil
}

// BeginTest consumes a test link (single use) and returns the identity
// provider redirect and the request ID for the request-tracking cookie. The
// link must be for the connection in the path.
func (s *SAMLService) BeginTest(ctx context.Context, key, baseURL, token string) (redirectURL, requestID string, err error) {
	if token == "" || !isSAMLPathKey(key) {
		return "", "", ErrSAMLTestLinkInvalid
	}
	var rec samlTestRecord
	ok, err := s.takeJSON(ctx, samlTestLinkPrefix+hashTestToken(token), &rec)
	if err != nil {
		return "", "", err
	}
	if !ok || rec.ConnectionKey != key {
		return "", "", ErrSAMLTestLinkInvalid
	}
	sp, err := s.testServiceProvider(key, baseURL, rec)
	if err != nil {
		return "", "", err
	}
	authnReq, err := sp.MakeAuthenticationRequest(rec.SSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", "", fmt.Errorf("build authn request: %w", err)
	}
	// As for a real sign-in: the persistent format is asked for in the
	// metadata, and an assertion without a stable subject fails the test.
	if authnReq.NameIDPolicy != nil {
		authnReq.NameIDPolicy.Format = nil
	}
	u, err := authnReq.Redirect("", sp)
	if err != nil {
		return "", "", fmt.Errorf("build redirect: %w", err)
	}
	rec.RequestID = authnReq.ID
	if err := s.putJSON(ctx, samlTestRequestPrefix+authnReq.ID, rec, samlTestLinkTTL); err != nil {
		return "", "", err
	}
	return u.String(), authnReq.ID, nil
}

// CompleteTest finishes a test when the posted response answers a test
// request (the request ID from the request-tracking cookie names one). It
// reports handled=false for a normal sign-in, which then continues as usual.
// A handled test records its result and never signs anyone in.
func (s *SAMLService) CompleteTest(ctx context.Context, key, baseURL string, r *http.Request,
	possibleRequestIDs []string) (handled bool, err error) {
	if len(possibleRequestIDs) != 1 || possibleRequestIDs[0] == "" {
		return false, nil
	}
	var rec samlTestRecord
	ok, err := s.takeJSON(ctx, samlTestRequestPrefix+possibleRequestIDs[0], &rec)
	if err != nil {
		return true, err
	}
	if !ok {
		return false, nil
	}
	res := s.runTest(ctx, key, baseURL, r, rec)
	now := time.Now().UTC()
	res.TestID, res.CheckedAt = rec.TestID, &now
	stored := samlStoredResult{TenantID: rec.TenantID, RequesterID: rec.RequesterID, Result: res}
	if perr := s.putJSON(ctx, samlTestResultPrefix+rec.TestID, stored, samlTestResultTTL); perr != nil {
		return true, perr
	}
	s.logger.Info("saml sign-in test finished", "connection", rec.ConnectionKey, "tenant_id", rec.TenantID,
		"status", res.Status, "reason", res.Reason)
	return true, nil
}

// runTest runs every check of a real sign-in on the tested values and stops
// before anything is written: no session, user, membership or binding.
func (s *SAMLService) runTest(ctx context.Context, key, baseURL string, r *http.Request, rec samlTestRecord) SAMLTestResult {
	failed := func(reason, detail string) SAMLTestResult {
		return SAMLTestResult{Status: SAMLTestFailed, Reason: reason, Detail: detail}
	}
	if rec.ConnectionKey != key {
		return failed(SAMLTestReasonInvalidResponse, SAMLTestDetailDestination)
	}
	tenantID, err := shared.IDFromString(rec.TenantID)
	if err != nil {
		return failed(SAMLTestReasonInternal, "")
	}
	t, err := s.tenantRepo.GetByID(ctx, tenantID)
	if err != nil {
		return failed(SAMLTestReasonInternal, "")
	}
	sp, err := s.testServiceProvider(key, baseURL, rec)
	if err != nil {
		return failed(SAMLTestReasonInvalidResponse, SAMLTestDetailOther)
	}
	if r.PostForm == nil {
		if ferr := r.ParseForm(); ferr != nil {
			return failed(SAMLTestReasonInvalidResponse, SAMLTestDetailUnreadable)
		}
	}
	cfg := samlTestProvider(tenantID, rec)
	assertion, perr := s.parseStrictResponse(ctx, sp, resolvedSAML{tenant: t, cfg: cfg}, r, []string{rec.RequestID})
	if perr != nil {
		s.logger.Info("saml sign-in test: response refused", "connection", rec.ConnectionKey, "error", perr)
		return failed(SAMLTestReasonInvalidResponse, samlTestDetailOf(perr))
	}
	email, name := extractEmailName(assertion)
	res := SAMLTestResult{Email: email, Name: name}
	if at := strings.LastIndex(email, "@"); at >= 0 && at < len(email)-1 {
		res.Domain = strings.ToLower(email[at+1:])
	}
	if email == "" {
		res.Status, res.Reason = SAMLTestFailed, SAMLTestReasonNoEmail
		return res
	}
	if samlEntraClaimsMismatch(assertion) {
		res.Status, res.Reason = SAMLTestFailed, SAMLTestReasonEntraMismatch
		return res
	}
	identity, _ := samlIdentity(assertion, tenantID)
	if !identity.Valid() {
		res.Status, res.Reason = SAMLTestFailed, SAMLTestReasonNoStableID
		return res
	}
	res.StableSubject = SAMLTestSubjectPersistent
	if strings.HasPrefix(identity.Issuer, samlEntraIssuerPrefix) && strings.Contains(identity.Subject, "/") {
		res.StableSubject = SAMLTestSubjectEntraObjectID
	}
	if res.Domain != "" && s.sso != nil && s.sso.domainVerifier != nil {
		if v, verr := s.sso.domainVerifier.IsVerifiedDomain(ctx, tenantID.String(), res.Domain); verr == nil {
			res.DomainVerified = &v
		}
	}
	res.Status = SAMLTestPassed
	return res
}

// TestResult returns a test's result to the administrator who started it, in
// the same organization; anything else reads as not found.
func (s *SAMLService) TestResult(ctx context.Context, tenantID shared.ID, requesterID, testID string) (*SAMLTestResult, error) {
	if !isTestID(testID) || requesterID == "" {
		return nil, ErrSAMLTestNotFound
	}
	raw, ok, err := s.tests.Get(ctx, samlTestResultPrefix+testID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrSAMLTestNotFound
	}
	var stored samlStoredResult
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return nil, ErrSAMLTestNotFound
	}
	if stored.TenantID != tenantID.String() || stored.RequesterID != requesterID {
		return nil, ErrSAMLTestNotFound
	}
	return &stored.Result, nil
}

// addressKey is the organization's SAML address key: the saved
// configuration's, else the reserved connection id.
func (s *SAMLService) addressKey(ctx context.Context, tenantID shared.ID) (string, *samldom.SAMLProvider, error) {
	p, err := s.repo.GetByTenant(ctx, tenantID)
	if err == nil {
		key := p.PathKey()
		return key, p, nil
	}
	if !errors.Is(err, samldom.ErrNotFound) {
		return "", nil, err
	}
	id, rerr := s.repo.GetReservedConnectionID(ctx, tenantID)
	if errors.Is(rerr, samldom.ErrNotFound) {
		return "", nil, ErrSAMLNoAddress
	}
	if rerr != nil {
		return "", nil, rerr
	}
	return id.String(), nil, nil
}

// testServiceProvider is the connection's service provider with the tested
// identity provider values as its trust.
func (s *SAMLService) testServiceProvider(key, baseURL string, rec samlTestRecord) (*saml.ServiceProvider, error) {
	md, err := buildIDPMetadata(samlTestProvider(shared.ID{}, rec))
	if err != nil {
		return nil, err
	}
	sp := s.baseServiceProvider(key, baseURL)
	sp.IDPMetadata = md
	return sp, nil
}

// samlTestProvider is a transient, never stored configuration holding the
// tested values; it is off, so nothing could sign in through it.
func samlTestProvider(tenantID shared.ID, rec samlTestRecord) *samldom.SAMLProvider {
	now := time.Now().UTC()
	return samldom.Reconstruct(shared.NewID(), tenantID, rec.EntityID, rec.SSOURL, rec.Certificate,
		nil, "viewer", false, false, now, now)
}

// validateSAMLTestTrust applies the save-time rules to the tested values, and
// requires an absolute http(s) sign-in URL (the browser is sent there).
func validateSAMLTestTrust(rec samlTestRecord) error {
	if rec.EntityID == "" || rec.SSOURL == "" {
		return samlValidationErr("idp_entity_id and idp_sso_url are required")
	}
	u, err := url.Parse(rec.SSOURL)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != schemeHTTPS && u.Scheme != "http") ||
		strings.ContainsAny(rec.SSOURL, "\\\r\n\t") {
		return samlValidationErr("idp_sso_url must be an absolute http(s) URL")
	}
	return validateCertificatePEM(rec.Certificate)
}

func (s *SAMLService) putJSON(ctx context.Context, key string, v any, ttl time.Duration) error {
	return putTestJSON(ctx, s.tests, key, v, ttl)
}

func (s *SAMLService) takeJSON(ctx context.Context, key string, v any) (bool, error) {
	return takeTestJSON(ctx, s.tests, key, v)
}

// putTestJSON stores a test record (SAML and OIDC tests).
func putTestJSON(ctx context.Context, store SAMLTestStore, key string, v any, ttl time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := store.Set(ctx, key, string(b), ttl); err != nil {
		return fmt.Errorf("sign-in test store: %w", err)
	}
	return nil
}

// takeTestJSON reads a test record once.
func takeTestJSON(ctx context.Context, store SAMLTestStore, key string, v any) (bool, error) {
	raw, ok, err := store.GetDel(ctx, key)
	if err != nil {
		return false, fmt.Errorf("sign-in test store: %w", err)
	}
	if !ok {
		return false, nil
	}
	// A record that does not decode is no record (the caller refuses).
	return json.Unmarshal([]byte(raw), v) == nil, nil
}

// randomToken is n random bytes: hex for a 16-byte id, base64url otherwise.
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random: %w", err)
	}
	if n == 16 {
		return hex.EncodeToString(b), nil
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// hashTestToken keys the link by a hash, so the store never holds the bearer
// value.
func hashTestToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func isTestID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// memorySAMLTestStore is the single-replica fallback.
type memorySAMLTestStore struct {
	mu   sync.Mutex
	vals map[string]memoryTestValue
	now  func() time.Time
}

type memoryTestValue struct {
	v   string
	exp time.Time
}

func newMemorySAMLTestStore() *memorySAMLTestStore {
	return &memorySAMLTestStore{vals: map[string]memoryTestValue{}, now: time.Now}
}

func (m *memorySAMLTestStore) Set(_ context.Context, key, value string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for k, v := range m.vals {
		if !v.exp.After(now) {
			delete(m.vals, k)
		}
	}
	m.vals[key] = memoryTestValue{v: value, exp: now.Add(ttl)}
	return nil
}

func (m *memorySAMLTestStore) Get(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.vals[key]
	if !ok || !v.exp.After(m.now()) {
		return "", false, nil
	}
	return v.v, true, nil
}

func (m *memorySAMLTestStore) GetDel(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.vals[key]
	delete(m.vals, key)
	if !ok || !v.exp.After(m.now()) {
		return "", false, nil
	}
	return v.v, true, nil
}
