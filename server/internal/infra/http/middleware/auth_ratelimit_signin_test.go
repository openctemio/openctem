package middleware_test

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
)

// The sign-in limit per address: correct sign-ins give their slot back, and an
// IPv6 /64 is one address. Both hold with the shared store, without one, and
// while the store is failing.

func unauthorizedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
}

func loginFrom(addr string) *http.Request {
	r := loginPost()
	r.RemoteAddr = addr
	return r
}

func signInStores() map[string]func() middleware.AuthRateLimitBackend {
	return map[string]func() middleware.AuthRateLimitBackend{
		"shared store": func() middleware.AuthRateLimitBackend { return newFakeStore() },
		"no store":     func() middleware.AuthRateLimitBackend { return nil },
		"store down": func() middleware.AuthRateLimitBackend {
			s := newFakeStore()
			s.fail = true
			return s
		},
	}
}

func TestSignInLimit_CorrectSignInsDoNotCount(t *testing.T) {
	for name, store := range signInStores() {
		t.Run(name, func(t *testing.T) {
			rl := newSharedRL(t, store(), "auth")
			good := rl.SignInMiddleware()(okHandler())
			bad := rl.SignInMiddleware()(unauthorizedHandler())
			for i := range 50 {
				if code := serve(good, loginPost()); code != http.StatusOK {
					t.Fatalf("correct sign-in %d: got %d, want 200", i+1, code)
				}
			}
			for i := range 5 {
				if code := serve(bad, loginPost()); code != http.StatusUnauthorized {
					t.Fatalf("wrong sign-in %d: got %d, want 401", i+1, code)
				}
			}
			if code := serve(bad, loginPost()); code != http.StatusTooManyRequests {
				t.Fatalf("6th wrong sign-in: got %d, want 429", code)
			}
			// A correct sign-in does not buy back what wrong ones spent.
			if code := serve(good, loginPost()); code != http.StatusTooManyRequests {
				t.Fatalf("sign-in after the limit: got %d, want 429", code)
			}
		})
	}
}

func TestSignInLimit_IPv6NetworkIsOneAddress(t *testing.T) {
	for name, store := range signInStores() {
		t.Run(name, func(t *testing.T) {
			rl := newSharedRL(t, store(), "auth")
			for mw, h := range map[string]http.Handler{
				"login":    rl.SignInMiddleware()(unauthorizedHandler()),
				"register": rl.RegisterMiddleware()(unauthorizedHandler()),
				"password": rl.PasswordMiddleware()(unauthorizedHandler()),
			} {
				refused := false
				for i := range 6 {
					addr := "[2001:db8:9:9::" + strconv.Itoa(i%2+1) + "]:4711"
					refused = serve(h, loginFrom(addr)) == http.StatusTooManyRequests
				}
				if !refused {
					t.Errorf("%s: 6 requests from two addresses of one /64 were not limited", mw)
				}
				if code := serve(h, loginFrom("[2001:db8:9:a::1]:4711")); code != http.StatusUnauthorized {
					t.Errorf("%s: another /64 got %d, want 401", mw, code)
				}
			}
		})
	}
}

func TestSignInLimit_SecondStepSuccessDoesNotCount(t *testing.T) {
	for name, store := range signInStores() {
		t.Run(name, func(t *testing.T) {
			rl := newSharedRL(t, store(), "auth")
			h := rl.MFAVerifyMiddleware()(okHandler())
			for i := range 40 {
				if code := serve(h, mfaPost("challenge-"+strconv.Itoa(i))); code != http.StatusOK {
					t.Fatalf("correct second step %d: got %d, want 200", i+1, code)
				}
			}
		})
	}
}

// The slot goes back in a real Redis too.
func TestSignInLimit_RealRedisGivesTheSlotBack(t *testing.T) {
	backend := middleware.NewRedisAuthRateLimitBackend(realRedis(t), nil)
	rl := newSharedRL(t, backend, "test-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	good := rl.SignInMiddleware()(okHandler())
	bad := rl.SignInMiddleware()(unauthorizedHandler())
	for i := range 20 {
		if code := serve(good, loginPost()); code != http.StatusOK {
			t.Fatalf("correct sign-in %d: got %d, want 200", i+1, code)
		}
	}
	for range 5 {
		serve(bad, loginPost())
	}
	if code := serve(bad, loginPost()); code != http.StatusTooManyRequests {
		t.Fatalf("6th wrong sign-in: got %d, want 429", code)
	}
}
