package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// noPermissions: nobody holds everything, so only a role says full data.
type noPermissions struct{}

func (noPermissions) HeldPermissions(context.Context, shared.ID, shared.ID) (bool, []string, error) {
	return false, nil, nil
}

type anyMember struct{}

func (anyMember) IsActiveMember(context.Context, shared.ID, shared.ID) (bool, error) {
	return true, nil
}

// What an AI application would see before it is connected: the caller's own
// number in the session's organization, and nothing that names another person,
// another organization or the organization's total.
func TestMCPMyReach_DB(t *testing.T) {
	h := newDSHarness(t)
	db := &postgres.DB{DB: h.db}
	scope := postgres.NewDataScopeRepository(db)
	repo := postgres.NewMCPOAuthRepository(db)
	svc, err := mcpoauthapp.NewService(mcpoauthapp.Config{
		Repository: repo, Connections: repo, Endpoints: mcpoauth.Endpoints{}, Members: anyMember{},
		Permissions: noPermissions{}, FullData: scope, Reach: scope, Logger: logger.NewNop(),
	})
	if err != nil {
		t.Fatal(err)
	}
	hd := handler.NewMCPConnectionsHandler(svc, logger.NewNop())
	ask := func(tenant, user shared.ID, query string) (int, map[string]any) {
		t.Helper()
		ctx := context.WithValue(t.Context(), middleware.TenantIDKey, tenant.String())
		ctx = context.WithValue(ctx, middleware.UserIDKey, user.String())
		rec := httptest.NewRecorder()
		hd.MyReach(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/mcp-access/my-reach"+query, nil))
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		return rec.Code, body
	}
	want := func(name string, body map[string]any, assets float64, full bool) {
		t.Helper()
		if len(body) != 2 || body["visible_assets"] != assets || body["full_data"] != full {
			t.Errorf("%s: %v, want %v assets and full_data %v and nothing else", name, body, assets, full)
		}
	}

	// A person who may read everything in the console still connects with none.
	_, body := ask(h.tenant, h.memberFull, "")
	want("full-data role, no team", body, 0, true)
	_, body = ask(h.tenant, h.memberFree, "")
	want("no role, no team", body, 0, false)

	// One asset of the member: only that member's number moves.
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
		SELECT $1, $2, id, 'secondary' FROM assets WHERE tenant_id = $2 AND name = $3 ON CONFLICT DO NOTHING`,
		h.memberFree.String(), h.tenant.String(), dsMarkerAssetA)
	_, body = ask(h.tenant, h.memberFree, "")
	want("one asset", body, 1, false)
	_, body = ask(h.tenant, h.memberFull, "")
	want("the other member", body, 0, true)
	// Naming another person or organization in the request changes nothing.
	_, body = ask(h.tenant, h.memberFull, "?user_id="+h.memberFree.String()+"&tenant_id="+h.tenant.String())
	want("asking for another person", body, 0, true)

	other := shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'reach-other', $2)`, other.String(), "reachother-"+other.String()[:8])
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})
	_, body = ask(other, h.memberFree, "")
	want("another organization", body, 0, false)

	if code, _ := ask(h.tenant, shared.ID{}, ""); code != http.StatusUnauthorized {
		t.Errorf("without a person: %d, want 401", code)
	}
}

// An API key never learns what its owner sees: the whole family of routes
// refuses keys.
func TestMCPMyReach_RefusesAPIKeys(t *testing.T) {
	for _, p := range []string{"/api/v1/mcp-access/my-reach", "/api/v1/mcp-access/status"} {
		if !middleware.APIKeyRouteDenied(p) {
			t.Errorf("%s accepts API keys", p)
		}
	}
}
