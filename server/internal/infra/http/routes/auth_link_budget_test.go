package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
)

// Linking a sign-in is limited where the proof is typed: at the start. A
// person who started in time finishes, even when the address has spent its
// starts; the completion keeps a limit of its own. The handlers are zero
// values: a request let through fails inside (500), which is not a 429.
func TestLinkBudgets_CountTheStartNotTheReturn(t *testing.T) {
	pass := func(next http.Handler) http.Handler { return next }
	for name, tc := range map[string]struct {
		register func(infrahttp.Router)
		base     string
	}{
		"organization sign-in": {
			register: func(r infrahttp.Router) { registerSSOLinkRoutes(r, &handler.SSOHandler{}, pass, nil) },
			base:     "/api/v1/me/sso-links/entra_id",
		},
		"social sign-in": {
			register: func(r infrahttp.Router) { registerIdentityLinkRoutes(r, &handler.OAuthHandler{}, pass, nil) },
			base:     "/api/v1/me/sign-in-method-links/google",
		},
	} {
		t.Run(name, func(t *testing.T) {
			router := infrahttp.NewChiRouter()
			tc.register(router)
			mux := recovered(router.(interface{ Handler() http.Handler }).Handler())
			do := func(step string) int {
				r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, tc.base+step, strings.NewReader(`{}`))
				r.RemoteAddr = "198.51.100.10:4000"
				r.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, r)
				return rec.Code
			}
			allowedBeforeLimit := func(step string, limit int) int {
				for i := range limit {
					if do(step) == http.StatusTooManyRequests {
						return i
					}
				}
				return limit
			}
			if n := allowedBeforeLimit("/start", 10); n >= 10 {
				t.Fatal("starting a link is not limited")
			}
			if code := do("/complete"); code == http.StatusTooManyRequests || code == http.StatusNotFound {
				t.Fatalf("a link started in time answered %d on the way back", code)
			}
			if n := allowedBeforeLimit("/complete", 200); n >= 200 {
				t.Fatal("finishing a link is not limited at all")
			}
		})
	}
}
