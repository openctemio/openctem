package unit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// A link made through the API is a link a person made: whatever the request
// says, the server records it as manual.
func TestAssetRelationshipHandler_ServerDecidesDiscoveryMethod(t *testing.T) {
	for _, claimed := range []string{"automatic", "imported", "inferred", "manual", "telepathy", ""} {
		for _, batch := range []bool{false, true} {
			name := "single/" + claimed
			if batch {
				name = "batch/" + claimed
			}
			t.Run(name, func(t *testing.T) {
				tenantID := shared.NewID()
				relRepo := NewMockRelationshipRepository()
				assetRepo := NewMockAssetRepository()
				log := newRelTestLogger()
				src := createRelTestAsset(t, assetRepo, tenantID, "api-service")
				tgt := createRelTestAsset(t, assetRepo, tenantID, "auth-service")
				h := handler.NewAssetRelationshipHandler(
					assetapp.NewAssetRelationshipService(relRepo, assetRepo, log), validator.New(), log)

				item := `"type":"authenticates_to","target_asset_id":"` + tgt.ID().String() +
					`","discovery_method":"` + claimed + `"`
				body, serve, want := "{"+item+"}", h.Create, http.StatusCreated
				if batch {
					body, serve, want = `{"items":[{`+item+`}]}`, h.BatchCreate, http.StatusOK
				}

				route := chi.NewRouteContext()
				route.URLParams.Add("id", src.ID().String())
				ctx := context.WithValue(context.Background(), chi.RouteCtxKey, route)
				ctx = context.WithValue(ctx, middleware.TenantIDKey, tenantID.String())
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(body))
				res := httptest.NewRecorder()
				serve(res, req)

				if res.Code != want {
					t.Fatalf("status = %d, body %s", res.Code, res.Body.String())
				}
				if relRepo.lastCreateRel == nil {
					t.Fatalf("nothing stored: %s", res.Body.String())
				}
				if got := relRepo.lastCreateRel.DiscoveryMethod(); got != asset.DiscoveryManual {
					t.Errorf("discovery method = %q, want manual", got)
				}
			})
		}
	}
}
