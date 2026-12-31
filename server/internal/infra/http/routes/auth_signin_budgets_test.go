package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The password sign-in limit (5 a minute per address) is its own: an office
// behind one address that spent it still signs in through SSO and SAML, and
// the IdP's back-channel logout is never refused for it. The handlers are
// zero values: a request the limiter lets through fails inside the handler
// (recovered as 500 here), which is not a 429.
func TestSignInBudgets_FederatedAndLogoutAreApartFromPasswordLogin(t *testing.T) {
	router := infrahttp.NewChiRouter()
	h := Handlers{
		LocalAuth: &handler.LocalAuthHandler{},
		SSO:       &handler.SSOHandler{},
		SAML:      &handler.SAMLHandler{},
	}
	pass := func(next http.Handler) http.Handler { return next }
	registerAuthRoutes(router, h, oauthTestConfig(), AuthConfig{Provider: config.AuthProviderLocal}, pass, pass, logger.NewNop())
	srv, ok := router.(interface{ Handler() http.Handler })
	if !ok {
		t.Fatal("router does not expose Handler()")
	}
	mux := recovered(srv.Handler())

	do := func(method, path string) int {
		r := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(`{}`))
		r.RemoteAddr = "198.51.100.10:4000"
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec.Code
	}

	// Spend the password sign-in budget of the address.
	refused := false
	for range 10 {
		if do(http.MethodPost, "/api/v1/auth/login") == http.StatusTooManyRequests {
			refused = true
			break
		}
	}
	if !refused {
		t.Fatal("the password sign-in limit never answered 429")
	}

	// Each federated step and the back-channel logout still answer, many
	// times over (an office signing in, an IdP ending sessions).
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/auth/sso/providers?org=acme"},
		{http.MethodGet, "/api/v1/auth/sso/okta/authorize"},
		{http.MethodPost, "/api/v1/auth/sso/okta/callback"},
		{http.MethodPost, "/api/v1/auth/backchannel-logout"},
		{http.MethodGet, "/api/v1/auth/saml/conn-1/metadata"},
		{http.MethodGet, "/api/v1/auth/saml/conn-1/login"},
		{http.MethodPost, "/api/v1/auth/saml/conn-1/login"},
		{http.MethodPost, "/api/v1/auth/saml/conn-1/acs"},
	} {
		for i := range 20 {
			if code := do(route.method, route.path); code == http.StatusTooManyRequests {
				t.Fatalf("%s %s request %d refused with 429 after the password limit was spent", route.method, route.path, i+1)
			}
		}
	}
	// And the password limit is still spent.
	if code := do(http.MethodPost, "/api/v1/auth/login"); code != http.StatusTooManyRequests {
		t.Fatalf("password sign-in after the federated requests: %d, want 429", code)
	}
}

func recovered(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil {
				w.WriteHeader(http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}
