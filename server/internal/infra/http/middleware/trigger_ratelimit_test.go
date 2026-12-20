package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func triggerCall(h http.Handler, tenant, user string) int {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scans/x/trigger", nil)
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, tenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, user)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req.WithContext(ctx))
	return rec.Code
}

// Scan starts are limited per member and per organization, in the store the
// replicas share: one member cannot use up the organization's budget, the
// organization's members together cannot pass its budget, two replicas do
// not double either, and another organization keeps its own budget.
func TestTriggerRateLimit_PerMemberAndPerTenantAcrossReplicas(t *testing.T) {
	store := newFakeStore()
	cfg := middleware.TriggerRateLimitConfig{ScanTriggersPerMin: 5, ScanTriggersPerUserPerMin: 2}
	a := middleware.NewSharedTriggerRateLimiter(cfg, store, logger.NewNop())
	b := middleware.NewSharedTriggerRateLimiter(cfg, store, logger.NewNop())
	t.Cleanup(a.Stop)
	t.Cleanup(b.Stop)
	replicas := []http.Handler{a.ScanMiddleware()(okHandler()), b.ScanMiddleware()(okHandler())}

	// One member: 2 starts, alternating replicas, then refused.
	for i := range 2 {
		if c := triggerCall(replicas[i%2], "t1", "alice"); c != http.StatusOK {
			t.Fatalf("alice start %d = %d", i, c)
		}
	}
	if c := triggerCall(replicas[0], "t1", "alice"); c != http.StatusTooManyRequests {
		t.Fatalf("alice over her budget on the other replica = %d, want 429", c)
	}
	// Her refused start did not spend the organization's budget: 3 left.
	for i, u := range []string{"bob", "bob", "carol"} {
		if c := triggerCall(replicas[i%2], "t1", u); c != http.StatusOK {
			t.Fatalf("%s start = %d", u, c)
		}
	}
	// The organization's budget (5) is spent, whoever asks.
	if c := triggerCall(replicas[1], "t1", "dave"); c != http.StatusTooManyRequests {
		t.Fatalf("a fresh member past the organization's budget = %d, want 429", c)
	}
	// Cross-tenant: another organization, and the same person there, are
	// not affected.
	if c := triggerCall(replicas[0], "t2", "alice"); c != http.StatusOK {
		t.Fatalf("alice in another organization = %d, want 200", c)
	}
	if c := triggerCall(replicas[1], "t2", "erin"); c != http.StatusOK {
		t.Fatalf("another organization = %d, want 200", c)
	}
}

// When the shared store fails, each replica still limits on its own.
func TestTriggerRateLimit_StoreDownStillLimits(t *testing.T) {
	store := newFakeStore()
	store.fail = true
	rl := middleware.NewSharedTriggerRateLimiter(middleware.TriggerRateLimitConfig{ScanTriggersPerMin: 3, ScanTriggersPerUserPerMin: 3}, store, logger.NewNop())
	t.Cleanup(rl.Stop)
	h := rl.ScanMiddleware()(okHandler())
	for i := range 3 {
		if c := triggerCall(h, "t1", "alice"); c != http.StatusOK {
			t.Fatalf("start %d = %d", i, c)
		}
	}
	if c := triggerCall(h, "t1", "alice"); c != http.StatusTooManyRequests {
		t.Fatalf("over the budget with the store down = %d, want 429", c)
	}
}
