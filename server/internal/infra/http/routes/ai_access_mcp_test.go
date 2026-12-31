package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	aiaccessapp "github.com/openctemio/openctem/server/internal/app/aiaccess"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type onlyThisPerson struct {
	aiaccess.Repository
	person shared.ID
}

func (o onlyThisPerson) LevelOf(_ context.Context, _, p shared.ID) (aiaccess.Held, error) {
	if p == o.person {
		return aiaccess.Held{Level: aiaccess.Use}, nil
	}
	return aiaccess.Held{}, nil
}

// An AI application counts by the person its key or its connection belongs to: a
// key of nobody and somebody who is not on the list get nothing, not even the list
// of tools.
func TestMCPRoute_NeedsAIAccess(t *testing.T) {
	saved, log, person := aiAccess, logger.NewNop(), shared.NewID()
	t.Cleanup(func() { aiAccess = saved })
	aiAccess = handler.NewAIAccessHandler(aiaccessapp.NewService(onlyThisPerson{person: person}, nil, log), log).Gate()
	call := func(provider, user string) (int, string) {
		auth := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := context.WithValue(r.Context(), middleware.TenantIDKey, shared.NewID().String())
				ctx = context.WithValue(ctx, middleware.AuthProviderKey, provider)
				if user != "" {
					ctx = context.WithValue(ctx, middleware.UserIDKey, user)
				}
				next.ServeHTTP(w, r.WithContext(ctx))
			})
		}
		router := infrahttp.NewChiRouter()
		registerMCPRoutes(router, handler.NewMCPHandler(nil, nil, nil, nil, nil, nil, nil, log), nil, auth, nil)
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		r.Header.Set("Content-Type", "application/json")
		router.(interface{ Handler() http.Handler }).Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, provider := range []string{string(middleware.AuthProviderAPIKey), string(middleware.AuthProviderMCPOAuth)} {
		code, body := call(provider, person.String())
		require.Equal(t, http.StatusOK, code, body)
		for _, other := range []string{"", shared.NewID().String()} {
			code, body = call(provider, other)
			require.Equal(t, http.StatusForbidden, code, body)
			require.Contains(t, body, "AI_ACCESS_REQUIRED")
		}
	}
	// The id of another sign-in service is no id of a person here.
	code, _ := call("oidc", person.String())
	require.Equal(t, http.StatusForbidden, code)
}
