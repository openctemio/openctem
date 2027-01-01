package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/app/sensorgrant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// can_scan says whether the sensor takes and runs a scan now, with its grant
// applied: a sensor still at trust level New does passive work only. The
// list, the poll and the single read agree, and another tenant sees nothing.
func TestSensorList_CanScanAppliesTheGrant(t *testing.T) {
	h := newGrantHarness(t)
	pg := &postgres.DB{DB: h.db}
	sh := NewSensorHandler(sensorapp.NewSensorService(postgres.NewSensorRepository(pg), nil, logger.NewNop()), validator.New(), logger.NewNop())
	sh.SetGrantService(sensorgrant.NewService(postgres.NewSensorGrantRepository(pg), postgres.NewSensorRepository(pg), logger.NewNop()))
	if _, err := h.db.ExecContext(context.Background(), `UPDATE sensors SET last_seen_at = now(), health = 'online' WHERE id = $1`, h.sensorID); err != nil {
		t.Fatal(err)
	}

	get := func(tenant, path, id string, serve http.HandlerFunc) map[string]any {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", id)
		ctx := context.WithValue(req.Context(), middleware.TenantIDKey, tenant)
		ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
		rec := httptest.NewRecorder()
		serve(rec, req.WithContext(ctx))
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		return out
	}
	want := func(can bool) {
		t.Helper()
		for _, path := range []string{"/api/v1/sensors", "/api/v1/sensors?changed_since="} {
			items, _ := get(h.tenantID, path, "", sh.List)["items"].([]any)
			if len(items) != 1 {
				t.Fatalf("%s: %d items", path, len(items))
			}
			if got := items[0].(map[string]any)["can_scan"]; got != can {
				t.Fatalf("%s: can_scan = %v, want %v", path, got, can)
			}
		}
		if got := get(h.tenantID, "/api/v1/sensors/"+h.sensorID, h.sensorID, sh.Get)["can_scan"]; got != can {
			t.Fatalf("GET one: can_scan = %v, want %v", got, can)
		}
	}

	want(false) // New: passive work only
	if _, err := h.db.ExecContext(context.Background(), `UPDATE sensors SET trust_level = 'trusted' WHERE id = $1`, h.sensorID); err != nil {
		t.Fatal(err)
	}
	want(true)

	if items, _ := get(shared.NewID().String(), "/api/v1/sensors", "", sh.List)["items"].([]any); len(items) != 0 {
		t.Fatalf("cross-tenant list: %v", items)
	}
}
