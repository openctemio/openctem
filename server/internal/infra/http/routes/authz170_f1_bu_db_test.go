package routes

// Research 170 (assets authz audit), fork 1: business-unit rollups are
// counted over every asset of the unit, not over the reader's data scope.
// Written to FAIL while the leak exists.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/asset"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// TestAuthz170F1_BusinessUnitCountsTenantWide: a business unit holds only
// asset B1 (outside memberA's scope, with one open high finding). memberA
// lists business units and reads asset_count 1 and finding_count 1.
func TestAuthz170F1_BusinessUnitCountsTenantWide(t *testing.T) {
	h := newDSHarness(t)
	bu := shared.NewID()
	h.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'ds-bu-B')`, bu.String(), h.tenant.String())
	h.exec(`INSERT INTO business_unit_assets (id, tenant_id, business_unit_id, asset_id) VALUES ($1, $2, $3, $4)`,
		shared.NewID().String(), h.tenant.String(), bu.String(), h.assetB.String())
	// Findings a person wrote: nothing scanned the assets.
	h.exec(`UPDATE findings SET source = 'manual' WHERE tenant_id = $1`, h.tenant.String())
	db := &postgres.DB{DB: h.db}
	repo := postgres.NewBusinessUnitRepository(db)
	if err := repo.RecalculateCounts(t.Context(), h.tenant, bu); err != nil {
		t.Fatal(err)
	}
	svc := asset.NewBusinessUnitService(repo, postgres.NewAssetRepository(db), logger.NewNop())
	svc.SetDataScope(h.enforcer)
	svc.SetNeverScanned(postgres.NewAssetLastScanRepository(db))
	router := infrahttp.NewChiRouter()
	registerBusinessUnitRoutes(router, handler.NewBusinessUnitHandler(svc, logger.NewNop()), Middleware(h.dsAuth), nil, passthrough)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)
	h.srv = srv

	// A unit holding only an out-of-scope asset is not visible to memberA
	// (research/233 D4): 404, never its counters.
	status, body := h.do(h.memberA, false, http.MethodGet, "/api/v1/business-units/"+bu.String(), nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET business unit holding only B1 = %d (%.200s), want 404", status, body)
	}
	neverScanned := "/api/v1/business-units/never-scanned"
	if status, body = h.do(h.memberA, false, http.MethodGet, neverScanned, nil); status != http.StatusOK || strings.Contains(body, bu.String()) {
		t.Errorf("GET never-scanned = %d (%.200s), want 200 without the unit", status, body)
	}

	// With in-scope asset A1 too, the unit is visible and its counters
	// cover A1 only.
	h.exec(`INSERT INTO business_unit_assets (id, tenant_id, business_unit_id, asset_id) VALUES ($1, $2, $3, $4)`,
		shared.NewID().String(), h.tenant.String(), bu.String(), h.assetA.String())
	if err := repo.RecalculateCounts(t.Context(), h.tenant, bu); err != nil {
		t.Fatal(err)
	}
	status, body = h.do(h.memberA, false, http.MethodGet, "/api/v1/business-units/"+bu.String(), nil)
	if status != http.StatusOK {
		t.Fatalf("GET business unit = %d (%.200s)", status, body)
	}
	if _, counts := h.do(h.memberA, false, http.MethodGet, neverScanned, nil); !strings.Contains(counts, `"`+bu.String()+`":1`) {
		t.Errorf("GET never-scanned = %.200s, want 1 for the unit", counts)
	}
	if !strings.Contains(body, `"asset_count":1`) {
		t.Errorf("memberA reads rollups over an out-of-scope asset (want asset_count 1): %.400s", body)
	}
}
