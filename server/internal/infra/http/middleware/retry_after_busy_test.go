package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

func retryAfter(t *testing.T, w *httptest.ResponseRecorder) int {
	t.Helper()
	n, err := strconv.Atoi(w.Header().Get("Retry-After"))
	if err != nil {
		t.Fatalf("%d answer has Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	return n
}

func refusal(t *testing.T, h http.Handler, tenant string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/x", nil)
	r = r.WithContext(context.WithValue(r.Context(), TenantIDKey, tenant))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestEveryOverloadAnswerHasRetryAfter(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	rl := NewTelemetryRateLimiter(1, 1, time.Minute, logger.NewNop())
	t.Cleanup(rl.Stop)

	// A handler that holds its place while the next request is sent.
	held := func(mw func(http.Handler) http.Handler) *httptest.ResponseRecorder {
		var h http.Handler
		var inner *httptest.ResponseRecorder
		depth := 0
		h = mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if depth == 0 {
				depth++
				inner = refusal(t, h, "org")
			}
		}))
		refusal(t, h, "org")
		return inner
	}
	keyed := rl.MiddlewareKeyed(func(*http.Request) string { return "k" }, "limited")(ok)
	tenant := rl.Middleware()(ok)
	refusal(t, keyed, "org")
	refusal(t, tenant, "org")

	for name, tc := range map[string]struct {
		w        *httptest.ResponseRecorder
		code     int
		min, max int
	}{
		"keyed limit":        {refusal(t, keyed, "org"), http.StatusTooManyRequests, 1, 120},
		"ingest rate":        {refusal(t, tenant, "org"), http.StatusTooManyRequests, 1, 120},
		"ingest concurrency": {held(NewTenantConcurrencyLimiter(1).Middleware()), http.StatusTooManyRequests, 1, 120},
		"server capacity":    {held(ConcurrencyLimit(1)), http.StatusServiceUnavailable, 1, 5},
	} {
		if tc.w.Code != tc.code {
			t.Fatalf("%s: got %d, want %d", name, tc.w.Code, tc.code)
		}
		if n := retryAfter(t, tc.w); n < tc.min || n > tc.max {
			t.Errorf("%s: Retry-After %d outside [%d, %d]", name, n, tc.min, tc.max)
		}
	}
}

func TestRetryAfter_TurnsAreSpread(t *testing.T) {
	saved, savedNow, now := retryAfterIntN, turnNow, time.Now()
	retryAfterIntN = func(int) int { return 0 }
	turnNow = func() time.Time { return now }
	t.Cleanup(func() { retryAfterIntN, turnNow = saved, savedNow })

	const rate = 20
	rl := NewTelemetryRateLimiter(rate, 1, time.Minute, logger.NewNop())
	t.Cleanup(rl.Stop)
	conc := NewTenantConcurrencyLimiter(1)
	conc.ShareTurns(rl)
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	byRate := rl.Middleware()(ok)
	if !conc.TryAcquire("org") {
		t.Fatal("no place")
	}
	byPlace := conc.Middleware()(ok)
	refusal(t, byRate, "org")

	perSecond := map[int]int{}
	for i := range 500 {
		h := byRate
		if i%2 == 1 {
			h = byPlace
		}
		w := refusal(t, h, "org")
		if w.Code != http.StatusTooManyRequests {
			continue // the rate limit had a token again
		}
		perSecond[retryAfter(t, w)]++
	}
	for second, n := range perSecond {
		if n > rate+1 {
			t.Errorf("%d callers told to come back after %d s, the limit allows %d a second", n, second, rate)
		}
	}
	// Another organization is not queued behind this one.
	refusal(t, byRate, "other")
	if n := retryAfter(t, refusal(t, byRate, "other")); n > 2 {
		t.Errorf("another organization waits %d s", n)
	}
}
