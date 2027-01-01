package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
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

// ownSSODrafts is an organization with nothing prepared; the other calls of the
// repository are not reached here.
type ownSSODrafts struct{ ssodraft.Repository }

func (ownSSODrafts) List(context.Context, shared.ID) ([]*ssodraft.Draft, error) { return nil, nil }

type ownSSOProofs struct{ ownersso.Proofs }

func (ownSSOProofs) StepUpMethodFor(context.Context, string, string) (authapp.StepUpMethod, error) {
	return authapp.StepUpTOTP, nil
}

func (ownSSOProofs) CompanySetupFor(context.Context, string, string, string) (*authapp.CompanySetup, error) {
	return nil, nil
}

func (ownSSOProofs) SignInConnection(context.Context, string, string) (shared.ID, shared.ID, error) {
	return shared.ID{}, shared.ID{}, nil
}

func (ownSSOProofs) AnotherOwnerHasCode(context.Context, string, string) (bool, error) {
	return false, nil
}

// An API key, an MCP connection and a request without a browser session get
// nothing here, whatever the role behind them.
func TestOwnerSetup_NoAPIKeyNoMCP(t *testing.T) {
	store := &ownSSOStub{}
	h := NewOrganizationSSOHandler(ownersso.NewService(ownersso.Deps{Store: store, Setup: ownSSOOpen{}, Locks: ownSSOOpen{},
		Drafts: ownSSODrafts{}, Proofs: ownSSOProofs{}}, logger.NewNop()), logger.NewNop())
	user, tenant, connection := shared.NewID(), shared.NewID(), shared.NewID()

	routes := map[string]struct {
		do     http.HandlerFunc
		method string
	}{
		"read":       {h.Get, http.MethodGet},
		"removal":    {h.Removal, http.MethodGet},
		"disconnect": {h.Disconnect, http.MethodPost},
		"prepare":    {h.CreateDraft, http.MethodPost},
		"edit":       {h.EditDraft, http.MethodPut},
		"discard":    {h.DiscardDraft, http.MethodDelete},
		"test":       {h.StartDraftTest, http.MethodPost},
		"result":     {h.DraftTestResult, http.MethodGet},
		"review":     {h.Review, http.MethodGet},
		"send back":  {h.SendBack, http.MethodPost},
		"turn on":    {h.TurnOn, http.MethodPost},
	}
	body, apiKeyID := `{"totp":"123456"}`, ""
	call := func(name, provider, session string) int {
		r := httptest.NewRequestWithContext(context.Background(), routes[name].method, "/", strings.NewReader(body))
		r.SetPathValue("id", connection.String())
		r.SetPathValue("draft_id", connection.String())
		r.SetPathValue("test_id", "t1")
		ctx := context.WithValue(r.Context(), middleware.UserIDKey, user.String())
		ctx = context.WithValue(ctx, middleware.TenantIDKey, tenant.String())
		ctx = context.WithValue(ctx, middleware.RoleKey, "owner")
		ctx = context.WithValue(ctx, middleware.SessionIDKey, session)
		ctx = context.WithValue(ctx, middleware.AuthProviderKey, provider)
		if apiKeyID != "" {
			ctx = context.WithValue(ctx, middleware.APIKeyIDKey, apiKeyID)
		}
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
	// A service account's key, whatever the request says it signed in with.
	apiKeyID = shared.NewID().String()
	for name := range routes {
		if got := call(name, "local", "s"); got != http.StatusForbidden {
			t.Errorf("%s with a service account's key: status %d, want 403", name, got)
		}
	}
	apiKeyID = ""
	if store.read != 0 {
		t.Errorf("the store was read %d times for refused callers", store.read)
	}
	if got := call("read", "local", "s"); got != http.StatusOK {
		t.Errorf("owner in a browser: status %d, want 200", got)
	}
}

// Like the other bodies of these routes, a disconnect is one object and
// nothing after it.
func TestDisconnect_RefusesDataAfterTheObject(t *testing.T) {
	store := &ownSSOStub{}
	h := NewOrganizationSSOHandler(ownersso.NewService(ownersso.Deps{Store: store, Setup: ownSSOOpen{}, Locks: ownSSOOpen{},
		Drafts: ownSSODrafts{}, Proofs: ownSSOProofs{}}, logger.NewNop()), logger.NewNop())
	for _, body := range []string{`{"totp":"123456"}{"totp":"654321"}`, `{"totp":"123456"} x`} {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(body))
		r.SetPathValue("id", shared.NewID().String())
		ctx := context.WithValue(r.Context(), middleware.UserIDKey, shared.NewID().String())
		ctx = context.WithValue(ctx, middleware.TenantIDKey, shared.NewID().String())
		ctx = context.WithValue(ctx, middleware.RoleKey, "owner")
		ctx = context.WithValue(ctx, middleware.SessionIDKey, "s")
		ctx = context.WithValue(ctx, middleware.AuthProviderKey, "local")
		w := httptest.NewRecorder()
		h.Disconnect(w, r.WithContext(ctx))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400: %s", body, w.Code, w.Body)
		}
	}
}
