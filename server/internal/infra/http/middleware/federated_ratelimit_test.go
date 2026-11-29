package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
)

// Federated sign-in steps and the IdP's back-channel logout used to share
// the 5-per-minute password sign-in bucket. Each federated step now has its
// own count per address, and the back-channel logout a wide budget of its
// own.

func fromOffice(method, path string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, path, nil)
	r.RemoteAddr = "198.51.100.20:4711"
	return r
}

func TestFederatedRateLimit_StepsCountedApart(t *testing.T) {
	cfg := middleware.DefaultAuthRateLimitConfig()
	cfg.FederatedRatePerMin = 3
	rl := newAuthRL(t, cfg)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	callback := rl.FederatedMiddleware("sso-callback")(ok)
	acs := rl.FederatedMiddleware("saml-acs")(ok)

	for i := range 3 {
		rec := httptest.NewRecorder()
		callback.ServeHTTP(rec, fromOffice(http.MethodPost, "/api/v1/auth/sso/x/callback"))
		if rec.Code != http.StatusOK {
			t.Fatalf("callback %d: %d", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	callback.ServeHTTP(rec, fromOffice(http.MethodPost, "/api/v1/auth/sso/x/callback"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("callback over its budget: %d, want 429", rec.Code)
	}
	rec = httptest.NewRecorder()
	acs.ServeHTTP(rec, fromOffice(http.MethodPost, "/api/v1/auth/saml/c/acs"))
	if rec.Code != http.StatusOK {
		t.Fatalf("another step shares the callback's count: %d", rec.Code)
	}
}

func TestFederatedRateLimit_DefaultBudgets(t *testing.T) {
	cfg := middleware.DefaultAuthRateLimitConfig()
	if cfg.FederatedRatePerMin != 60 || cfg.BackchannelRatePerMin != 120 || cfg.LoginRatePerMin != 5 {
		t.Fatalf("budgets: federated %d, back-channel %d, login %d", cfg.FederatedRatePerMin, cfg.BackchannelRatePerMin, cfg.LoginRatePerMin)
	}
	rl := newAuthRL(t, cfg)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	login := rl.LoginMiddleware()(ok)
	logout := rl.BackchannelLogoutMiddleware()(ok)
	for range 10 {
		login.ServeHTTP(httptest.NewRecorder(), fromOffice(http.MethodPost, "/api/v1/auth/login"))
	}
	for i := range 120 {
		rec := httptest.NewRecorder()
		logout.ServeHTTP(rec, fromOffice(http.MethodPost, "/api/v1/auth/backchannel-logout"))
		if rec.Code != http.StatusOK {
			t.Fatalf("back-channel logout %d refused: %d", i+1, rec.Code)
		}
	}
}
