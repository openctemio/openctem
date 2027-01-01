package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	redisinfra "github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// sharedStore is one store both replicas count in.
type sharedStore struct {
	mu    sync.Mutex
	limit int // the test's own small limit
	used  map[string]int
	fail  bool
}

func (s *sharedStore) Counter(string, int, time.Duration) (AuthRateCounter, error) { return s, nil }

func (s *sharedStore) Allow(_ context.Context, key string) (*redisinfra.MiddlewareRateLimitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return nil, errors.New("redis down")
	}
	if s.used[key] >= s.limit {
		return &redisinfra.MiddlewareRateLimitResult{RetryAt: time.Now().Add(time.Minute), ResetAt: time.Now().Add(time.Hour)}, nil
	}
	s.used[key]++
	return &redisinfra.MiddlewareRateLimitResult{Allowed: true, Remaining: s.limit - s.used[key], ResetAt: time.Now().Add(time.Hour)}, nil
}

// Refund gives one request back.
func (s *sharedStore) Refund(_ context.Context, key, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[key] > 0 {
		s.used[key]--
	}
	return nil
}

// tokenIsGrantAndUser reads "<grant>.<user>" from the token.
type tokenIsGrantAndUser struct{}

func (tokenIsGrantAndUser) AuthenticateAccessToken(_ context.Context, raw, _ string, _ *shared.ID, _ mcpoauthapp.DPoPRequest) (*mcpoauthapp.Principal, error) {
	grant, user, _ := strings.Cut(strings.TrimPrefix(raw, mcpoauth.AccessTokenPrefix), ".")
	return &mcpoauthapp.Principal{GrantID: grant, TenantID: "t", UserID: user}, nil
}

// A person's connections, on any replica, spend one budget; another person's
// is untouched; a store failure keeps the endpoint up and limited.
func TestMCPCredentialAuth_PersonBudgetIsShared(t *testing.T) {
	store := &sharedStore{limit: 3, used: map[string]int{}}
	replica := func() http.Handler {
		noKeys := func(next http.Handler) http.Handler { return next }
		return MCPCredentialAuth(noKeys, tokenIsGrantAndUser{}, store, logger.NewNop())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
	}
	a, b := replica(), replica()
	call := func(h http.Handler, grant, user string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+mcpoauth.AccessTokenPrefix+grant+"."+user)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for i, c := range []struct {
		h     http.Handler
		grant string
	}{{a, "g1"}, {b, "g1"}, {b, "g2"}} {
		if rec := call(c.h, c.grant, "alice"); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	rec := call(a, "g3", "alice")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("a new connection got a new budget: %d %v", rec.Code, rec.Header())
	}
	if !strings.Contains(rec.Body.String(), "all of your connected applications share one hourly budget") {
		t.Fatalf("the refusal does not say why: %s", rec.Body.String())
	}
	if rec := call(a, "g4", "bob"); rec.Code != http.StatusOK {
		t.Fatalf("another person: %d", rec.Code)
	}

	store.fail = true
	ok, refused := 0, 0
	for i := range apiKeyBurst + 5 {
		// A new connection each time: only the person's own budget can refuse.
		if call(b, "down-"+strings.Repeat("x", i+1), "carol").Code == http.StatusOK {
			ok++
		} else {
			refused++
		}
	}
	if ok != apiKeyBurst || refused != 5 {
		t.Fatalf("store down: %d served, %d refused, want %d and 5", ok, refused, apiKeyBurst)
	}
}

// An API key spends its own limit, never its owner's application budget.
func TestMCPCredentialAuth_APIKeysKeepTheirOwnLimit(t *testing.T) {
	store := &sharedStore{limit: 0, used: map[string]int{}} // every person is over budget
	keys := func(next http.Handler) http.Handler { return next }
	h := MCPCredentialAuth(keys, tokenIsGrantAndUser{}, store, logger.NewNop())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for token, want := range map[string]int{"oct_key": http.StatusOK, mcpoauth.AccessTokenPrefix + "g1.alice": http.StatusTooManyRequests} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", token, rec.Code, want)
		}
	}
}
