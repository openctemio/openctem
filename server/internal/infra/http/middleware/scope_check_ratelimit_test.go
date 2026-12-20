package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The scope check runs the scan gate over up to 200 targets per call, so it
// is limited per member (and per organization), in a budget of its own: a
// burst of checks does not use up the scan trigger budget, and one member
// over the limit does not stop another.
func TestScopeCheckMiddleware_LimitsPerMember(t *testing.T) {
	rl := middleware.NewTriggerRateLimiter(middleware.TriggerRateLimitConfig{
		ScopeChecksPerUserPerMin: 2, ScopeChecksPerMin: 100,
	}, logger.NewNop())
	defer rl.Stop()
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	check := rl.ScopeCheckMiddleware()(ok)
	call := func(h http.Handler, tenant, user string) int {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check", nil)
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenant)
		c = context.WithValue(c, middleware.UserIDKey, user)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req.WithContext(c))
		return rec.Code
	}
	for i := range 2 {
		if c := call(check, "tenant-a", "u1"); c != http.StatusOK {
			t.Fatalf("call %d = %d, want 200", i, c)
		}
	}
	if c := call(check, "tenant-a", "u1"); c != http.StatusTooManyRequests {
		t.Errorf("call over the member budget = %d, want 429", c)
	}
	if c := call(check, "tenant-a", "u2"); c != http.StatusOK {
		t.Errorf("another member = %d, want 200", c)
	}
	// The same person in another organization has a budget there.
	if c := call(check, "tenant-b", "u1"); c != http.StatusOK {
		t.Errorf("same member, another organization = %d, want 200", c)
	}
	if c := call(rl.ScanMiddleware()(ok), "tenant-a", "u1"); c != http.StatusOK {
		t.Errorf("scan trigger after the check limit = %d, want 200", c)
	}
}

// The organization budget is the backstop across members.
func TestScopeCheckMiddleware_LimitsPerOrganization(t *testing.T) {
	rl := middleware.NewTriggerRateLimiter(middleware.TriggerRateLimitConfig{
		ScopeChecksPerUserPerMin: 100, ScopeChecksPerMin: 3,
	}, logger.NewNop())
	defer rl.Stop()
	check := rl.ScopeCheckMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	codes := []int{}
	for _, u := range []string{"u1", "u2", "u3", "u4"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check", nil)
		c := context.WithValue(req.Context(), middleware.TenantIDKey, "tenant-a")
		c = context.WithValue(c, middleware.UserIDKey, u)
		rec := httptest.NewRecorder()
		check.ServeHTTP(rec, req.WithContext(c))
		codes = append(codes, rec.Code)
	}
	if codes[3] != http.StatusTooManyRequests {
		t.Errorf("fourth member's check = %d, want 429 (organization budget 3)", codes[3])
	}
}
