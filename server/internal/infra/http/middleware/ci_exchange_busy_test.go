package middleware_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
)

// signedToken is a token whose signature part says whether the fake check
// and the fake handler accept it.
func signedToken(iss, sig string) string {
	return strings.TrimSuffix(ciToken(iss), "sig") + sig
}

func signInReq(ip, tenant, iss, sig string) *http.Request {
	return exchangeRaw(ip, `{"tenant_id":"`+tenant+`","id_token":"`+signedToken(iss, sig)+`"}`)
}

// signInHandler answers 201 to a good token and 401 to any other.
func signInHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b [4096]byte
		n, _ := r.Body.Read(b[:])
		if strings.Contains(string(b[:n]), `.good"`) {
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
}

// fakePrecheck knows the GitLab issuer only and accepts good tokens.
func fakePrecheck(verify func(middleware.CISignIn) bool) middleware.SignInPrecheck {
	return func(_ context.Context, in middleware.CISignIn) func(context.Context) bool {
		if !strings.Contains(in.IDToken, ciTokenPayload(gitlabIss)) {
			return nil
		}
		return func(context.Context) bool {
			if verify != nil {
				return verify(in)
			}
			return strings.HasSuffix(in.IDToken, ".good")
		}
	}
}

func ciTokenPayload(iss string) string { return strings.Split(ciToken(iss), ".")[1] }

func newBusyExchange(t *testing.T, cfg middleware.CIExchangeRateLimitConfig, backend middleware.AuthRateLimitBackend) http.Handler {
	t.Helper()
	l := middleware.NewCIExchangeRateLimiter(cfg, backend, nil)
	t.Cleanup(l.Stop)
	return l.Middleware()(signInHandler())
}

func busyStores() map[string]middleware.AuthRateLimitBackend {
	return map[string]middleware.AuthRateLimitBackend{"shared store": newFakeStore(), "in memory": nil}
}

func TestCIExchange_ValidTokensFromOneAddressAreNotLimited(t *testing.T) {
	for name, backend := range busyStores() {
		t.Run(name, func(t *testing.T) {
			h := newBusyExchange(t, middleware.CIExchangeRateLimitConfig{PerIdentityPerMin: 60, PerIPPerMin: 600}, backend)
			for i := range 1000 {
				if code := serve(h, signInReq("198.51.100.30", tenantA, gitlabIss, "good")); code != http.StatusCreated {
					t.Fatalf("sign-in %d: got %d, want 201", i+1, code)
				}
			}
		})
	}
}

func TestCIExchange_WrongTokensStayLimited(t *testing.T) {
	for name, backend := range busyStores() {
		t.Run(name, func(t *testing.T) {
			h := newBusyExchange(t, middleware.CIExchangeRateLimitConfig{
				PerIdentityPerMin: 60, PerIPPerMin: 600, Precheck: fakePrecheck(nil),
			}, backend)
			for i := range 60 {
				if code := serve(h, signInReq("198.51.100.31", tenantA, gitlabIss, "bad")); code != http.StatusUnauthorized {
					t.Fatalf("attempt %d: got %d, want 401", i+1, code)
				}
			}
			if code := serve(h, signInReq("198.51.100.31", tenantA, gitlabIss, "bad")); code != http.StatusTooManyRequests {
				t.Fatalf("attempt 61: got %d, want 429", code)
			}
		})
	}
}

func TestCIExchange_JunkTokensDoNotBlockValidOnes(t *testing.T) {
	for name, backend := range busyStores() {
		t.Run(name, func(t *testing.T) {
			h := newBusyExchange(t, middleware.CIExchangeRateLimitConfig{
				PerIdentityPerMin: 60, PerIPPerMin: 600, Precheck: fakePrecheck(nil),
			}, backend)
			for range 600 {
				serve(h, signInReq("198.51.100.32", tenantA, gitlabIss, "bad"))
			}
			for i := range 100 {
				if code := serve(h, signInReq("198.51.100.32", tenantA, gitlabIss, "good")); code != http.StatusCreated {
					t.Fatalf("valid sign-in %d after wrong ones: got %d, want 201", i+1, code)
				}
			}
		})
	}
}

func TestCIExchange_OtherOrganizationUnaffected(t *testing.T) {
	for name, backend := range busyStores() {
		t.Run(name, func(t *testing.T) {
			// No check at all: organization B has only its own limits.
			h := newBusyExchange(t, middleware.CIExchangeRateLimitConfig{PerIdentityPerMin: 60, PerIPPerMin: 100}, backend)
			for range 1000 {
				serve(h, signInReq("198.51.100.33", tenantA, gitlabIss, "bad"))
			}
			if code := serve(h, signInReq("198.51.100.33", tenantB, gitlabIss, "good")); code != http.StatusCreated {
				t.Fatalf("organization B behind the same address: got %d, want 201", code)
			}
		})
	}
}

func TestCIExchange_OverBudgetLaneIsBounded(t *testing.T) {
	var running, peak, perA, peakA atomic.Int32
	release := make(chan struct{})
	track := func(cur, max *atomic.Int32) {
		n := cur.Add(1)
		for {
			m := max.Load()
			if n <= m || max.CompareAndSwap(m, n) {
				return
			}
		}
	}
	h := newBusyExchange(t, middleware.CIExchangeRateLimitConfig{
		PerIdentityPerMin: 1, PerIPPerMin: 1000, LaneWait: 20 * time.Millisecond,
		Precheck: fakePrecheck(func(in middleware.CISignIn) bool {
			track(&running, &peak)
			if in.TenantID == tenantA {
				track(&perA, &peakA)
				defer perA.Add(-1)
			}
			defer running.Add(-1)
			<-release
			return true
		}),
	}, nil)
	tenants := []string{tenantA, tenantB, "33333333-3333-3333-3333-333333333333"}
	for _, tn := range tenants {
		serve(h, signInReq("198.51.100.34", tn, gitlabIss, "bad")) // fills the organization's budget
	}
	var wg sync.WaitGroup
	var refused atomic.Int32
	for i := range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if serve(h, signInReq("198.51.100.34", tenants[i%3], gitlabIss, "good")) == http.StatusTooManyRequests {
				refused.Add(1)
			}
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for refused.Load() < 52 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(release)
	wg.Wait()
	if peak.Load() != 8 || peakA.Load() > 4 || refused.Load() != 52 {
		t.Fatalf("at once %d (organization A %d), refused %d; want 8, at most 4, 52", peak.Load(), peakA.Load(), refused.Load())
	}
}

func TestCIExchange_UnknownIssuerIsNotChecked(t *testing.T) {
	var checks atomic.Int32
	h := newBusyExchange(t, middleware.CIExchangeRateLimitConfig{
		PerIdentityPerMin: 1, PerIPPerMin: 100,
		Precheck: fakePrecheck(func(middleware.CISignIn) bool { checks.Add(1); return true }),
	}, nil)
	serve(h, signInReq("198.51.100.35", tenantA, githubIss, "bad"))
	if code := serve(h, signInReq("198.51.100.35", tenantA, githubIss, "good")); code != http.StatusTooManyRequests || checks.Load() != 0 {
		t.Fatalf("got %d after %d checks, want 429 and none", code, checks.Load())
	}
}

// A storm of valid sign-ins from one address, counted in a real Redis.
func TestCIExchange_StormWithRedis(t *testing.T) {
	backend := middleware.NewRedisAuthRateLimitBackend(realRedis(t), nil)
	h := newBusyExchange(t, middleware.CIExchangeRateLimitConfig{
		PerIdentityPerMin: 60, PerIPPerMin: 600, Precheck: fakePrecheck(nil),
	}, backend)
	tenant := fmt.Sprintf("storm-%d", time.Now().UnixNano())
	ip := fmt.Sprintf("10.%d.%d.7", time.Now().UnixNano()%250, time.Now().UnixNano()/251%250)
	var admitted atomic.Int32
	var wg sync.WaitGroup
	places := make(chan struct{}, 200)
	start := time.Now()
	for range 1000 {
		places <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-places }()
			if serve(h, signInReq(ip, tenant, gitlabIss, "good")) == http.StatusCreated {
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	if admitted.Load() != 1000 {
		t.Fatalf("admitted %d of 1000 valid sign-ins", admitted.Load())
	}
	if d := time.Since(start); d > time.Minute {
		t.Fatalf("the storm took %s", d)
	}
	for range 60 {
		serve(h, signInReq(ip, tenant, gitlabIss, "bad"))
	}
	if code := serve(h, signInReq(ip, tenant, gitlabIss, "bad")); code != http.StatusTooManyRequests {
		t.Fatalf("wrong tokens are no longer limited: %d", code)
	}
}
