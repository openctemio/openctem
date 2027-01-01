package middleware

import (
	"context"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Sign-in limits per network: the address is counted as an IPv4 address or an
// IPv6 /64, and a request that signs someone in gives its slot back, so many
// people behind one address are not slowed down by their own sign-ins. The
// slot is taken before the handler runs, so guesses sent at the same time are
// still limited.

// refundTimeout bounds giving a slot back to the shared store.
const refundTimeout = 2 * time.Second

// clientNetwork is the key of a per-address auth limit.
func clientNetwork(r *http.Request) string { return httpsec.NetworkKey(getClientIP(r)) }

// SignInMiddleware is the login limit for a route whose 2xx answer means the
// caller proved a password or a second factor. Only other answers count.
// Never use it on a route that answers 2xx without checking a credential.
func (a *AuthRateLimiter) SignInMiddleware() func(http.Handler) http.Handler {
	return a.loginLimiter.refunding(clientNetwork)
}

// MFAVerifyMiddleware is MFAMiddleware for the routes that check a code or a
// key: a correct one gives the per-address slot back. The per-challenge count
// is kept.
func (a *AuthRateLimiter) MFAVerifyMiddleware() func(http.Handler) http.Handler {
	perIP := a.mfaIPLimiter.refunding(func(r *http.Request) string { return "mfa-ip:" + clientNetwork(r) })
	perChallenge := a.mfaLimiter.middleware(mfaChallengeKey)
	return func(next http.Handler) http.Handler {
		return perIP(perChallenge(next))
	}
}

// statusRecorder keeps the status a handler answered with.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(code int) {
	if w.status == 0 && code >= http.StatusOK {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// succeeded reports a 2xx answer; a handler that writes no status answers 200.
func (w *statusRecorder) succeeded() bool {
	return w.status == 0 || (w.status >= http.StatusOK && w.status < http.StatusMultipleChoices)
}

// thenRefund runs next and calls refund when it answered 2xx. A handler that
// panics refunds nothing.
func thenRefund(next http.Handler, refund func(context.Context)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if !rec.succeeded() {
			return
		}
		// The caller may already be gone; the slot still goes back.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), refundTimeout)
		defer cancel()
		refund(ctx)
	})
}
