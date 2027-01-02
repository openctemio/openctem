package oidc

// Workload identity tokens: the OIDC tokens CI providers (GitHub Actions,
// GitLab CI) give a job to prove which repository, ref and pipeline it is
// (docs/rfcs/RFC-051-ci-runner-identity-and-gate.md). Unlike an id_token they
// come with no nonce and no client; the audience is what the relying party
// told the job to ask for.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
)

// workloadLeeway is the clock skew tolerated on exp, nbf and iat. Smaller
// than the sign-in leeway: CI tokens live minutes.
const workloadLeeway = time.Minute

// MaxWorkloadTokenLifetime refuses tokens whose exp is further than this
// from their iat: a stolen long-lived token is worth more.
const MaxWorkloadTokenLifetime = 24 * time.Hour

// WorkloadExpectations pin a workload token to one issuer and audience.
type WorkloadExpectations struct {
	Issuer   string
	Audience string
	// NormalizeAudience, when set, is applied to Audience and to every aud of
	// the token before they are compared (nil: compared as they are). It is
	// used only after the signature and the issuer verified, and an empty
	// result matches nothing.
	NormalizeAudience func(string) string
	// JTIOptional admits a token without a jti (providers that never send
	// one). Its replay key is then the SHA-256 of the whole token
	// (TokenHashJTIPrefix + hex): a token is still good for one exchange.
	JTIOptional bool
	// IgnoreTimes skips the clock checks (exp, nbf, iat); the lifetime bound
	// and the presence of iat and exp still apply. Only for a preview that
	// shows an administrator whether a sample token verifies; never for an
	// exchange.
	IgnoreTimes bool
	// Keys, when set, are the administrator's pasted signing keys: the
	// token is verified with them only, and neither the discovery document
	// nor the JWKS is fetched. A token naming another key fails with
	// ErrPastedKeyUnknown.
	Keys *StaticKeySet
	// CachedOnly verifies with the keys already held (pasted, or fetched
	// earlier): no network request is made.
	CachedOnly bool
}

// TokenHashJTIPrefix starts the replay key of a token that carries no jti.
const TokenHashJTIPrefix = "sha256:"

// WorkloadToken is a verified workload token.
type WorkloadToken struct {
	Claims    map[string]any
	Issuer    string
	Subject   string
	JTI       string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// KeyID is the kid of the key that verified the token (empty when the
	// token named none).
	KeyID string
}

// ErrWorkloadLifetime: a verified workload token lives longer than
// MaxWorkloadTokenLifetime.
var ErrWorkloadLifetime = errors.New("lifetime is too long")

// ErrWorkloadClaims: a verified workload token lacks iat, exp, sub or a
// usable jti.
var ErrWorkloadClaims = errors.New("required claim missing")

// UnverifiedIssuer reads the iss claim of a token without verifying it, to
// choose which issuer to verify it against. Never trust anything else from
// an unverified token.
func UnverifiedIssuer(raw string) (string, error) {
	if raw == "" || len(raw) > MaxTokenSize {
		return "", errors.New("token is empty or too large")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", errors.New("token is not a JWS compact serialization")
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	payload, err := jwtv5.NewParser().DecodeSegment(parts[1])
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.Iss == "" {
		return "", errors.New("token has no readable issuer")
	}
	return claims.Iss, nil
}

// UnverifiedKeyID reads the kid of a token's header without verifying the
// token, to tell an administrator which key a refused token named. Never use
// it to choose or trust a key.
func UnverifiedKeyID(raw string) string {
	if raw == "" || len(raw) > MaxTokenSize {
		return ""
	}
	header, _, ok := strings.Cut(raw, ".")
	if !ok {
		return ""
	}
	var h struct {
		Kid string `json:"kid"`
	}
	b, err := jwtv5.NewParser().DecodeSegment(header)
	if err != nil || json.Unmarshal(b, &h) != nil {
		return ""
	}
	return h.Kid
}

// UnverifiedClaims decodes a token's payload without verifying it, for a
// display that says so (a CI trust preview). Never trust what it returns.
func UnverifiedClaims(raw string) (map[string]any, error) {
	if raw == "" || len(raw) > MaxTokenSize {
		return nil, errors.New("token is empty or too large")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("token is not a JWS compact serialization")
	}
	payload, err := jwtv5.NewParser().DecodeSegment(parts[1])
	if err != nil {
		return nil, errors.New("token payload is not readable")
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil || m == nil {
		return nil, errors.New("token payload is not a JSON object")
	}
	return m, nil
}

// discoveredJWKS is the jwks_uri an issuer's discovery document named.
type discoveredJWKS struct {
	// fetchMu serializes fetches of this document: concurrent exchanges wait
	// for the one in flight instead of all fetching it.
	fetchMu sync.Mutex

	// Guarded by Client.mu.
	uri         string
	fetchedAt   time.Time // last successful fetch
	attemptedAt time.Time // last fetch attempt
	lastErr     error
}

// workloadJWKSURI returns the issuer's JWKS URI from its discovery document,
// cached for jwksTTL. The document's issuer must equal the issuer exactly and
// the JWKS must be served over https by the issuer's own host: a discovery
// document cannot point key retrieval somewhere else.
//
// When the issuer cannot be reached, the last document is used for up to
// jwksMaxStale (as the keys are), and a failed fetch is not repeated within
// jwksMinRefresh: an issuer outage neither stops every exchange once the
// hour is up nor makes each exchange wait on the issuer.
func (c *Client) workloadJWKSURI(ctx context.Context, issuer string) (string, error) {
	// The cache is keyed on the configured issuer only (never a token's
	// spelling), and an invalid issuer never gets an entry.
	if err := ValidateIssuer(issuer); err != nil {
		return "", fmt.Errorf("issuer %w", err)
	}
	c.mu.Lock()
	if c.discovery == nil {
		c.discovery = map[string]*discoveredJWKS{}
	}
	d, ok := c.discovery[issuer]
	if !ok {
		d = &discoveredJWKS{}
		c.discovery[issuer] = d
	}
	if d.uri != "" && c.now().Sub(d.fetchedAt) < jwksTTL {
		uri := d.uri
		c.mu.Unlock()
		return uri, nil
	}
	c.mu.Unlock()

	d.fetchMu.Lock()
	defer d.fetchMu.Unlock()
	c.mu.Lock()
	switch {
	case d.uri != "" && c.now().Sub(d.fetchedAt) < jwksTTL:
		// Fetched by the call this one waited for.
		uri := d.uri
		c.mu.Unlock()
		return uri, nil
	case !d.attemptedAt.IsZero() && c.now().Sub(d.attemptedAt) < jwksMinRefresh && d.lastErr != nil:
		uri, err := c.staleDiscovery(d, d.lastErr)
		c.mu.Unlock()
		return uri, err
	}
	d.attemptedAt = c.now()
	c.mu.Unlock()

	uri, err := c.fetchDiscovery(ctx, issuer)
	c.mu.Lock()
	defer c.mu.Unlock()
	d.lastErr = err
	if err != nil {
		return c.staleDiscovery(d, err)
	}
	d.uri, d.fetchedAt = uri, c.now()
	return uri, nil
}

// cachedJWKSURI returns the issuer's JWKS URI if a discovery within
// jwksMaxStale named it; it never fetches.
func (c *Client) cachedJWKSURI(issuer string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := c.discovery[issuer]; d != nil && d.uri != "" && c.now().Sub(d.fetchedAt) < jwksMaxStale {
		return d.uri, nil
	}
	return "", fmt.Errorf("%w: no keys held for the issuer", ErrJWKSUnavailable)
}

// HasCachedKey reports whether a token of the issuer signed with kid can be
// verified with keys already held.
func (c *Client) HasCachedKey(issuer, kid string) bool {
	uri, err := c.cachedJWKSURI(issuer)
	if err != nil {
		return false
	}
	_, ok := c.cachedKey(uri, kid, jwksMaxStale)
	return ok
}

// staleDiscovery returns the last discovered JWKS URI while it is within
// jwksMaxStale, else ErrJWKSUnavailable. c.mu is held.
func (c *Client) staleDiscovery(d *discoveredJWKS, err error) (string, error) {
	if d.uri != "" && c.now().Sub(d.fetchedAt) < jwksMaxStale {
		return d.uri, nil
	}
	return "", fmt.Errorf("%w: discovery: %w", ErrJWKSUnavailable, err)
}

func (c *Client) fetchDiscovery(ctx context.Context, issuer string) (string, error) {
	body, err := c.get(ctx, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return "", err
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("%w: invalid document", ErrDiscoveryInvalid)
	}
	if !workloadIssuerMatches(issuer, doc.Issuer) {
		return "", fmt.Errorf("%w: %q does not match %q", ErrIssuerMismatch, doc.Issuer, issuer)
	}
	if err := requireHTTPS(doc.JWKSURI, true); err != nil {
		return "", fmt.Errorf("%w: jwks_uri is not a plain https URL", ErrDiscoveryInvalid)
	}
	iu, _ := url.Parse(issuer)
	ju, _ := url.Parse(doc.JWKSURI)
	if iu == nil || ju == nil || !sameHTTPSHost(iu, ju) {
		return "", fmt.Errorf("%w: jwks_uri is not on the issuer's host", ErrDiscoveryInvalid)
	}
	return doc.JWKSURI, nil
}

// VerifyWorkloadToken verifies a CI workload token with the shared core
// (VerifyJWT: signature, alg allowlist, iss, aud, exp, nbf, iat) and the
// workload rules: iat required, a bounded lifetime, and
// the presence of sub and jti (or, with JTIOptional, a replay key derived
// from the token). Every failure is an error; the caller must
// refuse the exchange. Replay (jti) is the caller's to check.
func (c *Client) VerifyWorkloadToken(ctx context.Context, raw string, exp WorkloadExpectations) (*WorkloadToken, error) {
	if raw == "" || len(raw) > MaxTokenSize {
		return nil, errors.New("token is empty or too large")
	}
	if exp.Issuer == "" || exp.Audience == "" {
		return nil, errors.New("incomplete expectations")
	}
	var jwksURI string
	if exp.Keys == nil {
		var uri string
		var err error
		if exp.CachedOnly {
			uri, err = c.cachedJWKSURI(exp.Issuer)
		} else {
			uri, err = c.workloadJWKSURI(ctx, exp.Issuer)
		}
		if err != nil {
			return nil, err
		}
		jwksURI = uri
	}
	claims := jwtv5.MapClaims{}
	var keyID string
	if err := c.VerifyJWT(ctx, raw, claims, TokenPolicy{
		JWKSURI:    jwksURI,
		Keys:       exp.Keys,
		cachedOnly: exp.CachedOnly,
		// aud is checked below, after the issuer (checkWorkloadAudience).
		AudienceCheckedByCaller: true,
		// iss is checked below (workloadIssuerMatches): the configured
		// issuer, or it with one trailing slash.
		IssuerCheckedByCaller: true,
		Leeway:                workloadLeeway,
		IgnoreTimes:           exp.IgnoreTimes,
		usedKey:               func(kid string) { keyID = kid },
	}); err != nil {
		// A token that expired may have the wrong audience as well: both are
		// named, or the person fixes one and meets the other. The times are
		// looked at only after the signature verified.
		if iss, _ := claims.GetIssuer(); errors.Is(err, jwtv5.ErrTokenExpired) && workloadIssuerMatches(exp.Issuer, iss) {
			if audErr := checkWorkloadAudience(claims, exp); errors.Is(audErr, jwtv5.ErrTokenInvalidAudience) {
				err = errors.Join(audErr, err)
			}
		}
		return nil, fmt.Errorf("token: %w", err)
	}
	if iss, _ := claims.GetIssuer(); !workloadIssuerMatches(exp.Issuer, iss) {
		return nil, fmt.Errorf("token: %w", jwtv5.ErrTokenInvalidIssuer)
	}
	if err := checkWorkloadAudience(claims, exp); err != nil {
		return nil, fmt.Errorf("token: %w", err)
	}
	iat, err := claims.GetIssuedAt()
	if err != nil || iat == nil {
		return nil, fmt.Errorf("token: %w: iat is missing", ErrWorkloadClaims)
	}
	expAt, err := claims.GetExpirationTime()
	if err != nil || expAt == nil {
		return nil, fmt.Errorf("token: %w: exp is missing", ErrWorkloadClaims)
	}
	if expAt.Sub(iat.Time) > MaxWorkloadTokenLifetime {
		return nil, fmt.Errorf("token: %w", ErrWorkloadLifetime)
	}
	sub, _ := claims.GetSubject()
	jti, _ := claims["jti"].(string)
	if jti == "" && exp.JTIOptional {
		sum := sha256.Sum256([]byte(raw))
		jti = TokenHashJTIPrefix + hex.EncodeToString(sum[:])
	}
	if sub == "" || jti == "" {
		return nil, fmt.Errorf("token: %w: sub or jti is missing", ErrWorkloadClaims)
	}
	if len(jti) > 255 {
		return nil, fmt.Errorf("token: %w: jti is too long", ErrWorkloadClaims)
	}
	return &WorkloadToken{Claims: map[string]any(claims), Issuer: exp.Issuer, Subject: sub, JTI: jti,
		IssuedAt: iat.Time, ExpiresAt: expAt.Time, KeyID: keyID}, nil
}

// checkWorkloadAudience requires the expected audience among the token's.
func checkWorkloadAudience(claims jwtv5.Claims, exp WorkloadExpectations) error {
	normalize := exp.NormalizeAudience
	if normalize == nil {
		normalize = func(s string) string { return s }
	}
	auds, err := claims.GetAudience()
	if err != nil {
		return err
	}
	want, some := normalize(exp.Audience), false
	for _, a := range auds {
		if n := normalize(a); n != "" && n == want {
			return nil
		}
		some = some || a != ""
	}
	if !some {
		return fmt.Errorf("%w: aud is missing", jwtv5.ErrTokenRequiredClaimMissing)
	}
	return jwtv5.ErrTokenInvalidAudience
}

// sameHTTPSHost reports whether two https URLs name the same host and port:
// the host name compared without case, and an absent port equal to 443 (a
// self-managed issuer written as https://gitlab.example.com:443 publishes
// its keys at https://gitlab.example.com/...).
func sameHTTPSHost(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return "443"
	}
	return a.Hostname() != "" && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

// workloadIssuerMatches reports whether a token's (or discovery document's)
// iss names the configured issuer: exactly, or with one trailing slash when
// the configured issuer has none (trust configurations are stored without
// trailing slashes, and some issuers spell themselves with one). Nothing else
// is relaxed, and the configured spelling alone keys the discovery cache.
func workloadIssuerMatches(configured, iss string) bool {
	return iss == configured || (!strings.HasSuffix(configured, "/") && iss == configured+"/")
}
