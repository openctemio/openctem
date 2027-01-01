package middleware

import (
	"context"
	"crypto/rand"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Per-tenant rate limiter for the runtime-telemetry ingest endpoint.
//
// The built-in RateLimiter in ratelimit.go keys on IP — fine for
// anonymous public endpoints, but not for /telemetry-events: many
// endpoint sensors deploy behind the same corporate NAT and would
// share one bucket, so a single noisy sensor would block the whole
// fleet. This limiter keys on the authenticated tenant instead.
//
// Defaults: 200 requests / second per tenant, burst 400. Each request
// carries up to 100 events (handler-enforced), so at steady state a
// tenant can push 20k events/s before being throttled — well above
// any realistic EDR fleet, but low enough that a compromised sensor
// key can't flood the table or the correlator.
//
// NOT YET WIRED INTO ROUTES. This file ships the type so a future
// PR can wire it without signature churn. Bootstrap path:
//   1. internal/server/handlers.go — construct TelemetryRateLimiter
//   2. routes/scanning.go registerSensorRoutes — thread it in and
//      apply .Middleware() on the /telemetry-events route.
// Left unwired here to keep the sensor-route signature stable for
// this PR; the P0 work (correlator, IOC, validation) can land
// without the route-registration change.

// TelemetryRateLimiter holds one token bucket per tenant. Old buckets
// are evicted after the configured idle window so long-dormant
// tenants don't leak memory.
type TelemetryRateLimiter struct {
	rate     rate.Limit
	burst    int
	idle     time.Duration
	log      *logger.Logger
	mu       sync.Mutex
	tenants  map[string]*telemetryTenantBucket
	done     chan struct{}
	stopped  chan struct{}
	stopOnce sync.Once
}

type telemetryTenantBucket struct {
	limiter  *rate.Limiter
	lastSeen time.Time
	// nextTurn is the last turn given to a refused upload.
	nextTurn time.Time
}

// NewTelemetryRateLimiter wires a per-tenant limiter with the given
// rate / burst. rps=0 disables the limiter (return a pass-through
// middleware). idle is how long a dormant tenant bucket survives
// before being evicted.
func NewTelemetryRateLimiter(rps float64, burst int, idle time.Duration, log *logger.Logger) *TelemetryRateLimiter {
	if burst <= 0 {
		burst = 1
	}
	if idle <= 0 {
		idle = 10 * time.Minute
	}
	rl := &TelemetryRateLimiter{
		rate:    rate.Limit(rps),
		burst:   burst,
		idle:    idle,
		log:     log.With("component", "telemetry-ratelimit"),
		tenants: make(map[string]*telemetryTenantBucket),
		done:    make(chan struct{}),
		stopped: make(chan struct{}),
	}
	go rl.gc()
	return rl
}

// Stop terminates the cleanup goroutine. Safe to call once.
func (rl *TelemetryRateLimiter) Stop() {
	rl.stopOnce.Do(func() { close(rl.done) })
	<-rl.stopped
}

// gc evicts buckets that have been idle past rl.idle. Runs every 1 m.
func (rl *TelemetryRateLimiter) gc() {
	defer close(rl.stopped)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-rl.done:
			return
		case <-ticker.C:
			rl.mu.Lock()
			cutoff := time.Now().Add(-rl.idle)
			for k, b := range rl.tenants {
				if b.lastSeen.Before(cutoff) {
					delete(rl.tenants, k)
				}
			}
			rl.mu.Unlock()
		}
	}
}

func (rl *TelemetryRateLimiter) bucket(tenantID string) *rate.Limiter {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.entry(tenantID).limiter
}

// entry returns the key's bucket, with rl.mu held.
func (rl *TelemetryRateLimiter) entry(tenantID string) *telemetryTenantBucket {
	b, ok := rl.tenants[tenantID]
	if !ok {
		b = &telemetryTenantBucket{limiter: rate.NewLimiter(rl.rate, rl.burst)}
		rl.tenants[tenantID] = b
	}
	b.lastSeen = time.Now()
	return b
}

// MaxOverloadRetryAfter is the longest wait a refused request is told.
const MaxOverloadRetryAfter = 120 * time.Second

// turnNow is the clock of turn (pinned in tests).
var turnNow = time.Now

// turn gives a refused upload of the organization the next free turn, one for
// each upload the rate allows, and returns the seconds until it plus up to a
// second at random. Past the longest wait it draws from its second half.
func (rl *TelemetryRateLimiter) turn(tenantID string) int {
	maxSecs := int(MaxOverloadRetryAfter / time.Second)
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b := rl.entry(tenantID)
	now := turnNow()
	next := b.nextTurn
	if next.Before(now) {
		next = now
	}
	next = next.Add(time.Duration(float64(time.Second) / float64(rl.rate)))
	if next.Sub(now) > MaxOverloadRetryAfter {
		return maxSecs/2 + retryAfterIntN(maxSecs/2+1)
	}
	b.nextTurn = next
	return min(maxSecs, int(math.Ceil(next.Sub(now).Seconds()))+retryAfterIntN(2))
}

// SpreadSeconds draws a wait from [lo, hi], so callers told to come back do
// not all return in the same second.
func SpreadSeconds(lo, hi int) int { return lo + retryAfterIntN(hi-lo+1) }

// retryAfterKey is the Retry-After of a keyed limit: the wait until the key's
// own next token, spread.
func (rl *TelemetryRateLimiter) retryAfterKey(key string) string {
	return strconv.Itoa(min(JitteredRetryAfter(rl.RefillTime(key)), int(MaxOverloadRetryAfter/time.Second)))
}

// Keys is the number of keys the limiter currently holds.
func (rl *TelemetryRateLimiter) Keys() int {
	if rl == nil {
		return 0
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.tenants)
}

// Allow reports whether key may make one more request now, consuming a token.
// A nil or disabled (rate 0) limiter allows everything.
func (rl *TelemetryRateLimiter) Allow(key string) bool {
	if rl == nil || rl.rate <= 0 {
		return true
	}
	return rl.bucket(key).Allow()
}

// RefillTime is how long until key's bucket holds a whole token again: zero
// when it has one now, or when the limiter is nil or disabled.
func (rl *TelemetryRateLimiter) RefillTime(key string) time.Duration {
	if rl == nil || rl.rate <= 0 {
		return 0
	}
	tokens := rl.bucket(key).Tokens()
	if tokens >= 1 {
		return 0
	}
	secs := (1 - tokens) / float64(rl.rate)
	if secs >= MaxRetryAfter.Seconds() {
		return MaxRetryAfter
	}
	return time.Duration(secs * float64(time.Second))
}

// MaxRetryAfter bounds every Retry-After computed by JitteredRetryAfter.
// The sensor SDK honors Retry-After up to the same 5 minutes.
const MaxRetryAfter = 5 * time.Minute

// retryAfterIntN draws the jitter in [0, n); a variable so a test can pin
// it. crypto/rand, so a client cannot predict the draw sequence.
var retryAfterIntN = func(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// JitteredRetryAfter is the Retry-After, in whole seconds, for a request
// refused by a bucket that holds a token again after refill: a uniform draw
// from [ceil(base), ceil(1.5 × base)] with base = max(refill, 1 s), bounded to
// [1 s, MaxRetryAfter]. It never tells a client to come back before the
// token exists (below the 5-minute bound), and the up to 50 % jitter spreads
// refused clients so they do not all retry in the same second.
func JitteredRetryAfter(refill time.Duration) int {
	base := min(max(refill, time.Second), MaxRetryAfter).Seconds()
	lo := int(math.Ceil(base))
	hi := int(math.Ceil(base * 1.5))
	n := lo + retryAfterIntN(hi-lo+1)
	return min(max(n, 1), int(MaxRetryAfter/time.Second))
}

// MiddlewareKeyed is Middleware with a caller-supplied bucket key (e.g. the
// authenticated sensor ID instead of the tenant), for endpoints whose budget is
// per-principal rather than per-tenant. An empty key passes through; a zero
// rate disables the limiter, as with Middleware.
func (rl *TelemetryRateLimiter) MiddlewareKeyed(keyFn func(*http.Request) string, message string) func(http.Handler) http.Handler {
	return rl.keyed(keyFn, message, false)
}

// MiddlewareRefunding is MiddlewareKeyed whose token a later handler gives
// back with GiveBackSlot, once the request proves not to be the kind the
// limit is for.
func (rl *TelemetryRateLimiter) MiddlewareRefunding(keyFn func(*http.Request) string, message string) func(http.Handler) http.Handler {
	return rl.keyed(keyFn, message, true)
}

type giveBackKey struct{}

// GiveBackSlot returns the token a refunding limiter took for this request
// (at most once; nothing without such a limiter).
func GiveBackSlot(ctx context.Context) {
	if give, ok := ctx.Value(giveBackKey{}).(func()); ok {
		give()
	}
}

func (rl *TelemetryRateLimiter) keyed(keyFn func(*http.Request) string, message string, refund bool) func(http.Handler) http.Handler {
	if rl.rate <= 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyFn(r)
			if key == "" {
				next.ServeHTTP(w, r)
				return
			}
			bucket := rl.bucket(key)
			if !bucket.Allow() {
				rl.log.Warn("keyed rate limit exceeded",
					"key", logSafe(key), "path", logSafe(RedactPath(r.URL.Path)))
				w.Header().Set("Retry-After", rl.retryAfterKey(key))
				apierror.TooManyRequests(message).WriteJSON(w)
				return
			}
			if refund {
				give := sync.OnceFunc(func() { bucket.ReserveN(time.Now(), -1) })
				r = r.WithContext(context.WithValue(r.Context(), giveBackKey{}, give))
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Middleware returns an http middleware that rejects a request with
// 429 when the calling tenant is over budget.
//
// The caller MUST place this AFTER sensor-key auth so the
// tenant-from-context lookup succeeds. If tenant is absent the
// middleware passes through (rely on the auth middleware to 401).
func (rl *TelemetryRateLimiter) Middleware() func(http.Handler) http.Handler {
	// Disabled limiter (rps=0) → pass-through, still installable
	// without ops worrying about over-blocking during initial rollout.
	if rl.rate <= 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tid := GetTenantID(r.Context())
			if tid == "" {
				next.ServeHTTP(w, r)
				return
			}
			if !rl.bucket(tid).Allow() {
				rl.log.Warn("ingest rate limit exceeded",
					"tenant_id", tid,
					"rate_per_sec", float64(rl.rate),
					"burst", rl.burst,
				)
				w.Header().Set("Retry-After", strconv.Itoa(rl.turn(tid)))
				apierror.TooManyRequests("ingest rate limit exceeded").WriteJSON(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// logSafe strips CR/LF so a request-derived value cannot forge log lines.
func logSafe(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "\r", " ")
}
