package middleware

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	redisinfra "github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Shared (cross-replica) budgets for the auth rate limits.
//
// An in-memory limiter counts per process, so with N API replicas behind a
// load balancer a password-guessing client gets N times the login budget.
// The auth buckets therefore count in a store every replica shares (Redis in
// production). When the store errors, the request is checked against the
// replica's own in-memory bucket instead: sign-in stays available during a
// Redis outage, still limited, just per replica again.

// authRateWindow is the window the per-minute auth budgets are counted over.
const authRateWindow = time.Minute

// AuthRateCounter is one shared auth bucket: Allow spends one request for key,
// Refund gives back the one Allow identified by id.
type AuthRateCounter interface {
	Allow(ctx context.Context, key string) (*redisinfra.MiddlewareRateLimitResult, error)
	Refund(ctx context.Context, key, id string) error
}

// AuthRateLimitBackend creates the shared counters for the auth limiters.
// name is unique per bucket ("auth:login", "console:login", ...).
type AuthRateLimitBackend interface {
	Counter(name string, limit int, window time.Duration) (AuthRateCounter, error)
}

// redisAuthRateLimitBackend keeps the auth buckets in Redis (sliding window,
// one sorted set per bucket and key, see redisinfra.RateLimiter).
type redisAuthRateLimitBackend struct {
	client *redisinfra.Client
	log    *logger.Logger
}

// NewRedisAuthRateLimitBackend returns a backend that keeps the auth budgets
// in Redis under "authrl:<bucket>:<key>". A nil client returns nil (the
// limiters then stay in-memory).
func NewRedisAuthRateLimitBackend(client *redisinfra.Client, log *logger.Logger) AuthRateLimitBackend {
	if client == nil {
		return nil
	}
	if log == nil {
		log = logger.NewNop()
	}
	return &redisAuthRateLimitBackend{client: client, log: log}
}

func (b *redisAuthRateLimitBackend) Counter(name string, limit int, window time.Duration) (AuthRateCounter, error) {
	rl, err := redisinfra.NewRateLimiter(b.client, "authrl:"+name, limit, window, b.log)
	if err != nil {
		return nil, err
	}
	return redisinfra.NewMiddlewareAdapter(rl), nil
}

// authBucket is one auth budget: the shared counter when a backend is wired,
// with the in-memory limiter as the fallback for a store error (and as the
// only limiter without a backend).
type authBucket struct {
	name   string
	limit  int
	local  *RateLimiter
	shared AuthRateCounter
	log    *logger.Logger
}

func newAuthBucket(name string, perMin int, cleanup time.Duration, backend AuthRateLimitBackend, log *logger.Logger) *authBucket {
	b := &authBucket{
		name:  name,
		limit: perMin,
		local: NewRateLimiter(&config.RateLimitConfig{
			Enabled:         true,
			RequestsPerSec:  float64(perMin) / 60.0,
			Burst:           perMin,
			CleanupInterval: cleanup,
		}, log),
		log: log,
	}
	if backend != nil {
		shared, err := backend.Counter(name, perMin, authRateWindow)
		if err != nil {
			if log != nil {
				log.Error("auth rate limit: shared bucket unavailable, using in-memory limits",
					"bucket", name, "error", err)
			}
		} else {
			b.shared = shared
		}
	}
	return b
}

// middleware limits requests by the key key returns.
func (b *authBucket) middleware(key func(*http.Request) string) func(http.Handler) http.Handler {
	return b.limiter(key, false)
}

// refunding is middleware that gives the slot back after a 2xx answer.
func (b *authBucket) refunding(key func(*http.Request) string) func(http.Handler) http.Handler {
	return b.limiter(key, true)
}

// take spends one slot of key k, in the shared store or, without one, in
// this replica's bucket. It returns how to give the slot back, or, when the
// budget is used up, how long until a slot is free.
func (b *authBucket) take(w http.ResponseWriter, r *http.Request, k string) (giveBack func(context.Context), retry time.Duration, ok bool) {
	if b.shared != nil {
		res, err := b.shared.Allow(r.Context(), k)
		if err == nil && res != nil {
			setRateLimitHeaders(w, b.limit, res.Remaining, res.ResetAt)
			if !res.Allowed {
				return nil, time.Until(res.RetryAt), false
			}
			return func(ctx context.Context) {
				if err := b.shared.Refund(ctx, k, res.ID); err != nil && b.log != nil {
					// The slot then ages out with the window.
					b.log.Warn("auth rate limit: could not give a slot back",
						"bucket", b.name, "error", err,
						"request_id", logSafe(GetRequestID(r.Context())))
				}
			}, 0, true
		}
		if b.log != nil {
			b.log.Warn("auth rate limit: shared store failed, using in-memory limit",
				"bucket", b.name, "error", err,
				"request_id", logSafe(GetRequestID(r.Context())))
		}
	}
	limiter := b.local.getVisitor(k)
	allowed := limiter.Allow()
	left := max(0, int(limiter.Tokens()))
	setRateLimitHeaders(w, b.limit, left, time.Now().Add(time.Duration(float64(b.limit-left)/float64(b.local.rate)*float64(time.Second))))
	if !allowed {
		return nil, time.Duration(b.local.retryAfterSeconds()) * time.Second, false
	}
	return func(context.Context) { b.local.refundKeyed(k) }, 0, true
}

// serveLocal limits by this replica's own bucket.
func (b *authBucket) serveLocal(w http.ResponseWriter, r *http.Request, k string, next http.Handler, refund bool) {
	if refund {
		next = thenRefund(next, func(context.Context) { b.local.refundKeyed(k) })
	}
	b.local.serveKeyed(w, r, k, next)
}

func (b *authBucket) limiter(key func(*http.Request) string, refund bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k := key(r)
			if b.shared == nil {
				b.serveLocal(w, r, k, next, refund)
				return
			}
			res, err := b.shared.Allow(r.Context(), k)
			if err != nil || res == nil {
				// Store down: stay available, limited per replica.
				if b.log != nil {
					b.log.Warn("auth rate limit: shared store failed, using in-memory limit",
						"bucket", b.name, "error", err,
						"request_id", logSafe(GetRequestID(r.Context())))
				}
				b.serveLocal(w, r, k, next, refund)
				return
			}

			setRateLimitHeaders(w, b.limit, res.Remaining, res.ResetAt)
			if !res.Allowed {
				retryAfter := max(1, int(time.Until(res.RetryAt).Seconds()))
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				if b.log != nil {
					b.log.Warn("auth rate limit exceeded",
						"bucket", b.name,
						"ip", logSafe(getClientIP(r)),
						"path", logSafe(RedactPath(r.URL.Path)),
						"request_id", logSafe(GetRequestID(r.Context())))
				}
				apierror.RateLimitExceeded().WriteJSON(w)
				return
			}
			if !refund {
				next.ServeHTTP(w, r)
				return
			}
			thenRefund(next, func(ctx context.Context) {
				if err := b.shared.Refund(ctx, k, res.ID); err != nil && b.log != nil {
					// The slot then ages out with the window.
					b.log.Warn("auth rate limit: could not give a slot back",
						"bucket", b.name, "error", err,
						"request_id", logSafe(GetRequestID(r.Context())))
				}
			}).ServeHTTP(w, r)
		})
	}
}
