package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type ownSSOStub struct{ read int }

func (s *ownSSOStub) Connections(context.Context, shared.ID) (identityprovider.OwnConnections, error) {
	s.read++
	return identityprovider.OwnConnections{}, nil
}

func (s *ownSSOStub) EndsSession(context.Context, shared.ID, shared.ID, string) (bool, error) {
	return false, nil
}

func (s *ownSSOStub) Check(context.Context, identityprovider.Disconnection) error { return nil }

func (s *ownSSOStub) Disconnect(context.Context, identityprovider.Disconnection) (identityprovider.Disconnected, error) {
	return identityprovider.Disconnected{}, nil
}

type ownSSOOpen struct{}

func (ownSSOOpen) RequireOwnerSetup(context.Context) error               { return nil }
func (ownSSOOpen) Get(context.Context, shared.ID) (*ssolock.Lock, error) { return nil, nil }

// An API key, an MCP connection and a request without a browser session get
// nothing here, whatever the role behind them.
func TestOwnerSetup_NoAPIKeyNoMCP(t *testing.T) {
	store := &ownSSOStub{}
	h := NewOrganizationSSOHandler(ownersso.NewService(ownersso.Deps{Store: store, Setup: ownSSOOpen{}, Locks: ownSSOOpen{}}, logger.NewNop()), logger.NewNop())
	user, tenant, connection := shared.NewID(), shared.NewID(), shared.NewID()

	routes := map[string]struct {
		do     http.HandlerFunc
		method string
	}{
		"read":       {h.Get, http.MethodGet},
		"removal":    {h.Removal, http.MethodGet},
		"disconnect": {h.Disconnect, http.MethodPost},
	}
	call := func(name, provider, session string) int {
		r := httptest.NewRequestWithContext(context.Background(), routes[name].method, "/", strings.NewReader(`{"totp":"123456"}`))
		r.SetPathValue("id", connection.String())
		ctx := context.WithValue(r.Context(), middleware.UserIDKey, user.String())
		ctx = context.WithValue(ctx, middleware.TenantIDKey, tenant.String())
		ctx = context.WithValue(ctx, middleware.RoleKey, "owner")
		ctx = context.WithValue(ctx, middleware.SessionIDKey, session)
		ctx = context.WithValue(ctx, middleware.AuthProviderKey, provider)
		w := httptest.NewRecorder()
		routes[name].do(w, r.WithContext(ctx))
		return w.Code
	}

	for name := range routes {
		for _, who := range []struct{ kind, provider, session string }{
			{"API key", middleware.AuthProviderAPIKey, "s"},
			{"MCP connection", middleware.AuthProviderMCPOAuth, "s"},
			{"no browser session", "local", ""},
		} {
			if got := call(name, who.provider, who.session); got != http.StatusForbidden {
				t.Errorf("%s with %s: status %d, want 403", name, who.kind, got)
			}
		}
	}
	if store.read != 0 {
		t.Errorf("the store was read %d times for refused callers", store.read)
	}
	if got := call("read", "local", "s"); got != http.StatusOK {
		t.Errorf("owner in a browser: status %d, want 200", got)
	}
}
