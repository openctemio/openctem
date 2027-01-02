package middleware

// Rate limit for the public CI token exchange (POST /api/v1/ci/oidc/exchange,
// docs/rfcs/RFC-051-ci-runner-identity-and-gate.md).
//
// Hosted CI runners share egress addresses across their customers, so one
// strict budget per address lets one busy pipeline fleet (or one attacker on
// the same runners) throttle every other organization's jobs. Two buckets
// instead, both shared by every API replica through the auth rate-limit
// store:
//
//   - per address: a wide backstop sized for a shared runner egress address.
//     It runs first and reads nothing but the address, so a flood is turned
//     away before the body is read.
//   - per pipeline identity: the organization (tenant_id) and the token's
//     issuer, from the request, at that address. The claims are NOT verified
//     here (the handler does that), so they only choose a bucket, never grant
//     anything: a client inventing new tenant ids or issuers gets fresh
//     identity buckets but stays inside the address backstop. The address is
//     part of the key so that a party who knows an organization's id (it is
//     in public pipeline files) cannot use up that organization's budget from
//     somewhere else by sending junk tokens naming it.
//
// A request whose body or token cannot be read is limited by address alone,
// in the identity bucket's budget.
//
// Only refused attempts stay counted: a sign-in answered 2xx gives both slots
// back. A sign-in over either budget is admitted when the organization
// registered the token's issuer and the token passes that trust with keys
// already held (ci_exchange_lane.go).
//
// The address slot is taken before the body is read. Over the address budget
// only a few bodies are read at once, under a short read deadline. A sign-in
// refused by the identity budget keeps its address slot when its body was slow
// to arrive.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// CIExchangeRateLimitConfig sets the two budgets, per minute.
type CIExchangeRateLimitConfig struct {
	// PerIdentityPerMin bounds one organization + issuer at one address.
	PerIdentityPerMin int
	// PerIPPerMin bounds one address across all organizations.
	PerIPPerMin int
	// Precheck decides a sign-in over its budget (nil: 429).
	Precheck SignInPrecheck
	// LaneWait is how long an over-budget sign-in waits for a place to be
	// checked (zero: 2 seconds).
	LaneWait time.Duration
	// BodyReadTimeout bounds how long the body of a sign-in over its address
	// budget may take to arrive (default 3 s).
	BodyReadTimeout time.Duration
}

// CISignIn is what an exchange request asks with, read from its body.
type CISignIn struct {
	TenantID, IDToken, CommitSHA, Repository string
}

// SignInPrecheck looks a sign-in up without any network request. It returns
// nil when the sign-in is not one to check (unknown issuer or key), else the
// function that verifies it.
type SignInPrecheck func(ctx context.Context, in CISignIn) (verify func(context.Context) bool)

// ciExchangeBodyLimit is the most of the body read to find the key; the
// handler refuses larger bodies itself (an OIDC token is a few KB).
const ciExchangeBodyLimit = 32 << 10

// signInBodyPrompt is the longest a body may take to arrive for a sign-in
// refused by the identity budget to give its address slot back.
const signInBodyPrompt = time.Second

// ciIssuerMaxLen bounds the issuer taken into the key.
const ciIssuerMaxLen = 512

// CIExchangeRateLimiter is the exchange route's limiter.
type CIExchangeRateLimiter struct {
	perIP       *authBucket
	perIdentity *authBucket
	precheck    SignInPrecheck
	lookups     *signInLane
	checks      *signInLane
	laneWait    time.Duration
	reads       *bodyReads
	bodyWait    time.Duration
	log         *logger.Logger
}

// NewCIExchangeRateLimiter builds the limiter. A nil backend keeps the
// budgets in memory (per replica).
func NewCIExchangeRateLimiter(cfg CIExchangeRateLimitConfig, backend AuthRateLimitBackend, log *logger.Logger) *CIExchangeRateLimiter {
	if cfg.PerIdentityPerMin <= 0 {
		cfg.PerIdentityPerMin = 60
	}
	if cfg.PerIPPerMin <= 0 {
		cfg.PerIPPerMin = 600
	}
	if cfg.LaneWait <= 0 {
		cfg.LaneWait = signInLaneWait
	}
	if cfg.BodyReadTimeout <= 0 {
		cfg.BodyReadTimeout = signInBodyWait
	}
	return &CIExchangeRateLimiter{
		reads: &bodyReads{byIP: map[string]int{}}, bodyWait: cfg.BodyReadTimeout,
		perIP:       newAuthBucket("ci-oidc:ip", cfg.PerIPPerMin, time.Minute, backend, log),
		perIdentity: newAuthBucket("ci-oidc:identity", cfg.PerIdentityPerMin, time.Minute, backend, log),
		precheck:    cfg.Precheck, laneWait: cfg.LaneWait, log: log,
		lookups: newSignInLane(), checks: newSignInLane(),
	}
}

// Middleware applies the address backstop, then the identity budget. A
// sign-in refused by the identity budget does not stay counted against the
// address, unless its body was slow to arrive.
func (l *CIExchangeRateLimiter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := getClientIP(r)
			bucket := l.perIP
			// The address is counted before the body is read.
			giveIP, retry, ok := l.perIP.take(w, r, ip)
			var signIn CISignIn
			admitted := next
			if !ok {
				signIn = l.readOverBudget(w, r, ip)
			} else {
				var key string
				started := time.Now()
				signIn, key, _ = readSignIn(r)
				prompt := time.Since(started) <= signInBodyPrompt
				bucket = l.perIdentity
				var giveIdentity func(context.Context)
				if giveIdentity, retry, ok = l.perIdentity.take(w, r, key); ok {
					thenRefund(next, func(ctx context.Context) {
						giveIdentity(ctx)
						giveIP(ctx)
					}).ServeHTTP(w, r)
					return
				}
				if prompt {
					giveBack(r, giveIP)
				} else {
					// The slot stays spent unless the sign-in succeeds.
					admitted = thenRefund(next, giveIP)
				}
			}
			if l.admitOverBudget(r.Context(), signIn) {
				admitted.ServeHTTP(w, r)
				return
			}
			if l.log != nil {
				l.log.Warn("auth rate limit exceeded", "bucket", bucket.name, "ip", logSafe(ip),
					"path", logSafe(RedactPath(r.URL.Path)), "request_id", logSafe(GetRequestID(r.Context())))
			}
			seconds := min(JitteredRetryAfter(retry), int(MaxOverloadRetryAfter/time.Second))
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			apierror.RateLimitExceeded().WriteJSON(w)
		})
	}
}

// giveBack returns a slot even when the caller is already gone.
func giveBack(r *http.Request, give func(context.Context)) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), refundTimeout)
	defer cancel()
	give(ctx)
}

// Stop ends the in-memory buckets' cleanup.
func (l *CIExchangeRateLimiter) Stop() {
	l.perIP.local.Stop()
	l.perIdentity.local.Stop()
}

// readSignIn reads the request's sign-in and the key it is counted under:
// (tenant_id, unverified issuer, address), or the address alone. The body is
// read (bounded) and handed back to the handler unchanged.
// whole is false when the body could not be read or is over the limit.
func readSignIn(r *http.Request) (in CISignIn, key string, whole bool) {
	ip := getClientIP(r)
	if r.Body == nil {
		return CISignIn{}, "ip:" + ip, true
	}
	head, err := io.ReadAll(io.LimitReader(r.Body, ciExchangeBodyLimit+1))
	// The rest (if any) stays readable, so the handler sees the whole body
	// and applies its own size limit.
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
	if err != nil || len(head) > ciExchangeBodyLimit {
		return CISignIn{}, "ip:" + ip, false
	}
	var v struct {
		TenantID   string `json:"tenant_id"`
		IDToken    string `json:"id_token"`
		CommitSHA  string `json:"commit_sha"`
		Repository string `json:"repository"`
	}
	if json.Unmarshal(head, &v) != nil {
		return CISignIn{}, "ip:" + ip, true
	}
	tenant := strings.ToLower(strings.TrimSpace(v.TenantID))
	iss := unverifiedIssuer(v.IDToken)
	if tenant == "" || iss == "" {
		return CISignIn{}, "ip:" + ip, true
	}
	sum := sha256.Sum256([]byte(tenant + "\x00" + iss + "\x00" + ip))
	return CISignIn{TenantID: tenant, IDToken: v.IDToken, CommitSHA: v.CommitSHA, Repository: v.Repository},
		"id:" + hex.EncodeToString(sum[:16]), true
}

// unverifiedIssuer returns the `iss` claim of a compact JWT without checking
// its signature, or "" when it cannot be read. Used only to pick a bucket.
func unverifiedIssuer(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return ""
	}
	iss := strings.TrimRight(strings.TrimSpace(c.Iss), "/")
	if iss == "" || len(iss) > ciIssuerMaxLen {
		return ""
	}
	return iss
}
