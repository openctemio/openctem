package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Another tenant reaches none of a business service's rows: every read and
// write answers 404 and changes nothing, and the list shows none of them.
func TestBusinessService_OtherTenantGetsNotFoundAndChangesNothing(t *testing.T) {
	db := openCycleDB(t)
	ctx := context.Background()
	owner := seedHandlerTenant(ctx, t, db)
	other := seedHandlerTenant(ctx, t, db)
	h := NewBusinessServiceHandler(postgres.NewBusinessServiceRepository(&postgres.DB{DB: db}), logger.NewNop())

	var svc, ownAsset, otherAsset string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO business_services (tenant_id, name, criticality, owner_email) VALUES ($1, 'owned', 'low', 'owner@example.com') RETURNING id`,
		owner).Scan(&svc); err != nil {
		t.Fatal(err)
	}
	for _, a := range []struct {
		tenant string
		id     *string
	}{{owner, &ownAsset}, {other, &otherAsset}} {
		if err := db.QueryRowContext(ctx,
			`INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, $2, 'domain') RETURNING id`,
			a.tenant, "bs-"+shared.NewID().String()+".example.com").Scan(a.id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO business_service_assets (tenant_id, service_id, asset_id) VALUES ($1, $2, $3)`, owner, svc, ownAsset); err != nil {
		t.Fatal(err)
	}

	call := func(fn http.HandlerFunc, method string, body any, params map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		var rd io.Reader = http.NoBody
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req := httptest.NewRequestWithContext(ctx, method, "/api/v1/business-services/"+svc, rd)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", svc)
		for k, v := range params {
			rctx.URLParams.Add(k, v)
		}
		c := context.WithValue(req.Context(), middleware.TenantIDKey, other)
		c = context.WithValue(c, middleware.UserIDKey, shared.NewID().String())
		c = context.WithValue(c, chi.RouteCtxKey, rctx)
		w := httptest.NewRecorder()
		fn(w, req.WithContext(c))
		return w
	}
	state := func() string {
		t.Helper()
		var s string
		var n int
		if err := db.QueryRowContext(ctx,
			`SELECT name || '/' || criticality, (SELECT count(*) FROM business_service_assets WHERE service_id = $1)
			   FROM business_services WHERE id = $1`, svc).Scan(&s, &n); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%s/%d", s, n)
	}

	for name, c := range map[string]struct {
		fn     http.HandlerFunc
		method string
		body   any
		params map[string]string
	}{
		"get":          {h.Get, http.MethodGet, nil, nil},
		"list assets":  {h.ListAssets, http.MethodGet, nil, nil},
		"update":       {h.Update, http.MethodPut, map[string]any{"name": "taken over", "criticality": "low"}, nil},
		"delete":       {h.Delete, http.MethodDelete, nil, nil},
		"link own":     {h.LinkAsset, http.MethodPost, map[string]any{"asset_id": otherAsset}, nil},
		"link owner's": {h.LinkAsset, http.MethodPost, map[string]any{"asset_id": ownAsset}, nil},
		"unlink":       {h.UnlinkAsset, http.MethodDelete, nil, map[string]string{"assetId": ownAsset}},
	} {
		if w := call(c.fn, c.method, c.body, c.params); w.Code != http.StatusNotFound {
			t.Errorf("%s by another tenant = %d %s, want 404", name, w.Code, w.Body.String())
		}
		if s := state(); s != "owned/low/1" {
			t.Fatalf("service after another tenant's %s = %s, want owned/low/1", name, s)
		}
	}

	w := call(h.List, http.MethodGet, nil, nil)
	var page struct {
		Data  []BusinessServiceResponse `json:"data"`
		Total int64                     `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || w.Code != http.StatusOK {
		t.Fatalf("list by another tenant = %d %s (%v)", w.Code, w.Body.String(), err)
	}
	if page.Total != 0 || len(page.Data) != 0 {
		t.Fatalf("another tenant listed %d services (total %d), want none", len(page.Data), page.Total)
	}
}
