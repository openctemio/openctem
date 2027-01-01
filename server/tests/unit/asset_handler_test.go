package unit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// testTenantID is a fixed tenant ID used in handler tests.
var testTenantID = shared.NewID()

// withTenantContext adds a tenant context to the request for testing.
// Uses "tenant_id" key to match middleware.GetTenantID() which extracts from JWT claims.
func withTenantContext(req *http.Request) *http.Request {
	ctx := context.WithValue(req.Context(), logger.ContextKey("tenant_id"), testTenantID.String())
	return req.WithContext(ctx)
}

// withAdminContext is withTenantContext for an authenticated administrator of
// the tenant: list reads compile the caller's data scope, and a caller who is
// neither an administrator nor tied to a user is refused (fail closed).
func withAdminContext(req *http.Request) *http.Request {
	ctx := context.WithValue(withTenantContext(req).Context(), middleware.IsAdminKey, true)
	ctx = context.WithValue(ctx, middleware.UserIDKey, shared.NewID().String())
	return req.WithContext(ctx)
}

// HandlerMockRepository is a mock for handler tests.
type HandlerMockRepository struct {
	assets map[string]*asset.Asset

	// The last list filter and tag-list query the service passed down.
	lastFilter   asset.Filter
	lastTagQuery asset.TagListQuery
	// The last compiled list query (the list query contract).
	lastWhere asset.WhereQuery
}

func NewHandlerMockRepository() *HandlerMockRepository {
	return &HandlerMockRepository{
		assets: make(map[string]*asset.Asset),
	}
}

func (m *HandlerMockRepository) Create(ctx context.Context, a *asset.Asset) error {
	m.assets[a.ID().String()] = a
	return nil
}

func (m *HandlerMockRepository) GetDisplayInfoByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]asset.DisplayInfo, error) {
	out := make(map[shared.ID]asset.DisplayInfo, len(ids))
	for _, id := range ids {
		a, err := m.GetByID(ctx, tenantID, id)
		if err != nil || a == nil {
			continue
		}
		out[id] = asset.DisplayInfo{ID: a.ID(), Name: a.Name(), Type: a.Type()}
	}
	return out, nil
}

func (m *HandlerMockRepository) GetByID(ctx context.Context, tenantID, id shared.ID) (*asset.Asset, error) {
	a, ok := m.assets[id.String()]
	if !ok {
		return nil, shared.ErrNotFound
	}
	// Verify tenant ownership (tenant-scoped query)
	if a.TenantID() != tenantID {
		return nil, shared.ErrNotFound
	}
	return a, nil
}

func (m *HandlerMockRepository) Update(ctx context.Context, a *asset.Asset) error {
	if _, ok := m.assets[a.ID().String()]; !ok {
		return shared.ErrNotFound
	}
	m.assets[a.ID().String()] = a
	return nil
}

func (m *HandlerMockRepository) Delete(ctx context.Context, tenantID, id shared.ID, _ *shared.ID) error {
	a, ok := m.assets[id.String()]
	if !ok {
		return shared.ErrNotFound
	}
	// Verify tenant ownership (tenant-scoped query)
	if a.TenantID() != tenantID {
		return shared.ErrNotFound
	}
	delete(m.assets, id.String())
	return nil
}

func (m *HandlerMockRepository) List(
	ctx context.Context,
	filter asset.Filter,
	opts asset.ListOptions,
	page pagination.Pagination,
) (pagination.Result[*asset.Asset], error) {
	m.lastFilter = filter
	var result []*asset.Asset
	for _, a := range m.assets {
		result = append(result, a)
	}

	total := int64(len(result))
	return pagination.Result[*asset.Asset]{
		Data:       result,
		Total:      total,
		Page:       page.Page,
		PerPage:    page.PerPage,
		TotalPages: int((total + int64(page.PerPage) - 1) / int64(page.PerPage)),
	}, nil
}

// ListWhere stands in for the postgres list: it cannot run the compiled SQL,
// so it returns the assets of the tenant bound as the first argument (the
// compiled WHERE always starts with the tenant predicate). The SQL itself is
// covered by the postgres and routes DB tests.
func (m *HandlerMockRepository) ListWhere(_ context.Context, q asset.WhereQuery) (asset.WhereResult, error) {
	m.lastWhere = q
	if q.Where == nil || len(q.Where.Args) == 0 {
		return asset.WhereResult{}, errors.New("uncompiled asset filter")
	}
	tenant := fmt.Sprint(q.Where.Args[0])
	data := make([]*asset.Asset, 0, len(m.assets))
	for _, a := range m.assets {
		if a.TenantID().String() == tenant {
			data = append(data, a)
		}
	}
	perPage := max(q.PerPage, 1)
	total := int64(len(data))
	return asset.WhereResult{
		Data: data, Total: total, Page: max(q.Page, 1), PerPage: perPage,
		TotalPages: int((total + int64(perPage) - 1) / int64(perPage)),
	}, nil
}

func (m *HandlerMockRepository) Count(ctx context.Context, filter asset.Filter) (int64, error) {
	return int64(len(m.assets)), nil
}

func (m *HandlerMockRepository) ExistsByName(ctx context.Context, tenantID shared.ID, name string) (bool, error) {
	for _, a := range m.assets {
		if a.TenantID() == tenantID && a.Name() == name {
			return true, nil
		}
	}
	return false, nil
}

func (m *HandlerMockRepository) GetByExternalID(ctx context.Context, tenantID shared.ID, provider asset.Provider, externalID string) (*asset.Asset, error) {
	for _, a := range m.assets {
		if a.TenantID() == tenantID && a.Provider() == provider && a.ExternalID() == externalID {
			return a, nil
		}
	}
	return nil, shared.ErrNotFound
}

func (m *HandlerMockRepository) GetByName(ctx context.Context, tenantID shared.ID, name string) (*asset.Asset, error) {
	for _, a := range m.assets {
		if a.TenantID() == tenantID && a.Name() == name {
			return a, nil
		}
	}
	return nil, shared.ErrNotFound
}

func (m *HandlerMockRepository) FindRepositoryByRepoName(ctx context.Context, tenantID shared.ID, repoName string) (*asset.Asset, error) {
	return nil, shared.ErrNotFound
}

func (m *HandlerMockRepository) FindRepositoryByFullName(ctx context.Context, tenantID shared.ID, fullName string) (*asset.Asset, error) {
	return nil, shared.ErrNotFound
}

func (m *HandlerMockRepository) FindByIP(_ context.Context, _ shared.ID, _ string) (*asset.Asset, error) {
	return nil, nil
}

func (m *HandlerMockRepository) FindByHostname(_ context.Context, _ shared.ID, _ string) (*asset.Asset, error) {
	return nil, nil
}

func (m *HandlerMockRepository) GetByNames(ctx context.Context, tenantID shared.ID, names []string) (map[string]*asset.Asset, error) {
	result := make(map[string]*asset.Asset)
	for _, a := range m.assets {
		if a.TenantID() == tenantID {
			for _, name := range names {
				if a.Name() == name {
					result[name] = a
				}
			}
		}
	}
	return result, nil
}

func (m *HandlerMockRepository) UpsertBatch(ctx context.Context, assets []*asset.Asset) (created int, updated int, persistedIDs map[string]shared.ID, err error) {
	persistedIDs = make(map[string]shared.ID, len(assets))
	for _, a := range assets {
		if _, exists := m.assets[a.ID().String()]; exists {
			updated++
		} else {
			created++
		}
		m.assets[a.ID().String()] = a
		persistedIDs[a.Name()] = a.ID()
	}
	return created, updated, persistedIDs, nil
}

func (m *HandlerMockRepository) ListDistinctTags(_ context.Context, _ shared.ID, _ asset.AccessScope, q asset.TagListQuery) (asset.TagList, error) {
	m.lastTagQuery = q
	out := asset.TagList{Tags: []string{"env-prod"}}
	if q.IncludeSystem {
		out.SystemTags = []string{"bug-bounty"}
	}
	return out, nil
}

func (m *HandlerMockRepository) GetAssetTypeBreakdown(_ context.Context, _ shared.ID, _ *shared.DataScope, _ *attribution.StateFilter) (map[string]asset.AssetTypeStats, error) {
	return make(map[string]asset.AssetTypeStats), nil
}

func (m *HandlerMockRepository) GetAverageRiskScore(_ context.Context, _ shared.ID, _ *shared.DataScope, _ *attribution.StateFilter) (float64, error) {
	return 0, nil
}

func (m *HandlerMockRepository) BatchUpdateRiskScores(_ context.Context, _ shared.ID, _ []*asset.Asset) error {
	return nil
}

func (m *HandlerMockRepository) BulkUpdateStatus(_ context.Context, _ shared.ID, ids []shared.ID, _ asset.Status, _ asset.StatusChangeRecord) (int64, error) {
	return int64(len(ids)), nil
}

func (m *HandlerMockRepository) GetAggregateStats(_ context.Context, _ shared.ID, _ asset.AccessScope, _, _, _ []string, _ string, _ []string, _ string, _ ...string) (*asset.AggregateStats, error) {
	return &asset.AggregateStats{
		ByType:        make(map[string]int),
		ByStatus:      make(map[string]int),
		ByCriticality: make(map[string]int),
		ByScope:       make(map[string]int),
		ByExposure:    make(map[string]int),
	}, nil
}

func (m *HandlerMockRepository) GetPropertyFacets(_ context.Context, _ shared.ID, _ asset.AccessScope, _ []string, _ string) ([]asset.PropertyFacet, error) {
	return nil, nil
}

func (m *HandlerMockRepository) SetCrownJewel(_ context.Context, _, _ shared.ID, _ bool, _ float64, _ string) error {
	return nil
}

func (m *HandlerMockRepository) ListAllNodes(_ context.Context, _ shared.ID) ([]asset.AssetNode, error) {
	return nil, nil
}

func newTestHandler() *handler.AssetHandler {
	repo := NewHandlerMockRepository()
	log := logger.NewDevelopment()
	v := validator.New()
	svc := assetapp.NewAssetService(repo, log)
	// By-id reads go through the enforcer (fail closed without one); it
	// reads the caller the way the auth middleware sets it.
	svc.SetDataScope(datascope.New(tenantAssets{}, func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, log))
	return handler.NewAssetHandler(svc, v, log)
}

func TestAssetHandler_Create_Success(t *testing.T) {
	h := newTestHandler()

	body := map[string]any{
		"name":        "Test Asset",
		"type":        "host",
		"criticality": "high",
		"description": "Test description",
		"tags":        []string{"production"},
	}
	jsonBody, _ := json.Marshal(body)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	req = withTenantContext(req)
	rec := httptest.NewRecorder()

	h.Create(rec, req)

	if rec.Code != http.StatusCreated {
		t.Errorf("expected status 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var response map[string]any
	json.Unmarshal(rec.Body.Bytes(), &response)

	if response["name"] != "test asset" {
		t.Errorf("expected name 'test asset', got %v", response["name"])
	}
}

func TestAssetHandler_Create_InvalidJSON(t *testing.T) {
	h := newTestHandler()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader([]byte("invalid json")))
	req.Header.Set("Content-Type", "application/json")
	req = withTenantContext(req)
	rec := httptest.NewRecorder()

	h.Create(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", rec.Code)
	}
}

func TestAssetHandler_Create_ValidationError(t *testing.T) {
	h := newTestHandler()

	tests := []struct {
		name string
		body map[string]any
	}{
		{
			name: "missing name",
			body: map[string]any{"type": "host", "criticality": "high"},
		},
		{
			name: "invalid type",
			body: map[string]any{"name": "Test", "type": "invalid", "criticality": "high"},
		},
		{
			name: "invalid criticality",
			body: map[string]any{"name": "Test", "type": "host", "criticality": "super"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jsonBody, _ := json.Marshal(tt.body)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader(jsonBody))
			req.Header.Set("Content-Type", "application/json")
			req = withTenantContext(req)
			rec := httptest.NewRecorder()

			h.Create(rec, req)

			if rec.Code != http.StatusUnprocessableEntity {
				t.Errorf("expected status 422, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestAssetHandler_Get_Success(t *testing.T) {
	h := newTestHandler()

	// First create an asset
	createBody := map[string]any{
		"name":        "Test Asset",
		"type":        "host",
		"criticality": "high",
	}
	jsonBody, _ := json.Marshal(createBody)
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader(jsonBody))
	createReq.Header.Set("Content-Type", "application/json")
	createReq = withTenantContext(createReq)
	createRec := httptest.NewRecorder()
	h.Create(createRec, createReq)

	var created map[string]any
	json.Unmarshal(createRec.Body.Bytes(), &created)
	assetID := created["id"].(string)

	// Get the asset
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/test-team/assets/"+assetID, nil)
	req.SetPathValue("id", assetID)
	req = withTenantContext(req)
	rec := httptest.NewRecorder()

	h.Get(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var response map[string]any
	json.Unmarshal(rec.Body.Bytes(), &response)

	if response["id"] != assetID {
		t.Errorf("expected id %s, got %v", assetID, response["id"])
	}
}

func TestAssetHandler_Get_NotFound(t *testing.T) {
	h := newTestHandler()

	notFoundID := shared.NewID().String()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/test-team/assets/"+notFoundID, nil)
	req.SetPathValue("id", notFoundID)
	req = withTenantContext(req)
	rec := httptest.NewRecorder()

	h.Get(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("expected status 404, got %d", rec.Code)
	}
}

func TestAssetHandler_Get_InvalidID(t *testing.T) {
	h := newTestHandler()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/test-team/assets/invalid-uuid", nil)
	req.SetPathValue("id", "invalid-uuid")
	req = withTenantContext(req)
	rec := httptest.NewRecorder()

	h.Get(rec, req)

	// Service returns NotFound for invalid IDs to prevent information disclosure
	// (don't reveal whether ID format is valid or not)
	if rec.Code != http.StatusNotFound {
		t.Errorf("expected status 404, got %d", rec.Code)
	}
}

func TestAssetHandler_Update_Success(t *testing.T) {
	h := newTestHandler()

	// Create asset
	createBody := map[string]any{
		"name":        "original name",
		"type":        "host",
		"criticality": "high",
	}
	jsonBody, _ := json.Marshal(createBody)
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader(jsonBody))
	createReq.Header.Set("Content-Type", "application/json")
	createReq = withTenantContext(createReq)
	createRec := httptest.NewRecorder()
	h.Create(createRec, createReq)

	var created map[string]any
	json.Unmarshal(createRec.Body.Bytes(), &created)
	assetID := created["id"].(string)

	// Update asset
	updateBody := map[string]any{
		"name":        "updated name",
		"criticality": "medium",
	}
	updateJson, _ := json.Marshal(updateBody)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/tenants/test-team/assets/"+assetID, bytes.NewReader(updateJson))
	req.SetPathValue("id", assetID)
	req.Header.Set("Content-Type", "application/json")
	req = withTenantContext(req)
	rec := httptest.NewRecorder()

	h.Update(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var response map[string]any
	json.Unmarshal(rec.Body.Bytes(), &response)

	if response["name"] != "updated name" {
		t.Errorf("expected name 'updated name', got %v", response["name"])
	}
}

// An edit made on an old value is refused with the current one, and nothing of
// it is stored; without expected values it works as before.
func TestAssetHandler_Update_ChangedMeanwhile(t *testing.T) {
	h := newTestHandler()
	send := func(call func(http.ResponseWriter, *http.Request), method, id string, body map[string]any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequestWithContext(t.Context(), method, "/api/v1/assets/"+id, bytes.NewReader(raw))
		req.SetPathValue("id", id)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		call(rec, withTenantContext(req))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	_, created := send(h.Create, http.MethodPost, "", map[string]any{"name": "two editors", "type": "host", "criticality": "low"})
	id, _ := created["id"].(string)

	code, body := send(h.Update, http.MethodPut, id, map[string]any{
		"criticality": "high", "description": "mine", "expected": map[string]string{"criticality": "medium", "description": ""},
	})
	details, _ := body["details"].(map[string]any)
	current, _ := details["current"].(map[string]any)
	if code != http.StatusConflict || body["code"] != "ASSET_CHANGED" || len(current) != 1 || current["criticality"] != "low" {
		t.Fatalf("an old value: %d %v", code, body)
	}
	code, body = send(h.Update, http.MethodPut, id, map[string]any{"criticality": "high", "expected": map[string]string{"criticality": "low"}})
	if code != http.StatusOK || body["criticality"] != "high" || body["description"] == "mine" {
		t.Errorf("the current value: %d %v", code, body)
	}
	if code, _ = send(h.Update, http.MethodPut, id, map[string]any{"criticality": "low", "expected": map[string]string{"risk_score": "1"}}); code != http.StatusBadRequest {
		t.Errorf("a field that is not compared: %d, want 400", code)
	}
	if code, _ = send(h.Update, http.MethodPut, id, map[string]any{"criticality": "low"}); code != http.StatusOK {
		t.Errorf("without expected values: %d, want 200", code)
	}
}

func TestAssetHandler_Update_PartialFields(t *testing.T) {
	h := newTestHandler()

	// Create asset
	createBody := map[string]any{
		"name":        "original name",
		"type":        "host",
		"criticality": "high",
		"description": "Original description",
	}
	jsonBody, _ := json.Marshal(createBody)
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader(jsonBody))
	createReq.Header.Set("Content-Type", "application/json")
	createReq = withTenantContext(createReq)
	createRec := httptest.NewRecorder()
	h.Create(createRec, createReq)

	var created map[string]any
	json.Unmarshal(createRec.Body.Bytes(), &created)
	assetID := created["id"].(string)

	// Update only criticality
	updateBody := map[string]any{
		"criticality": "low",
	}
	updateJson, _ := json.Marshal(updateBody)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/tenants/test-team/assets/"+assetID, bytes.NewReader(updateJson))
	req.SetPathValue("id", assetID)
	req.Header.Set("Content-Type", "application/json")
	req = withTenantContext(req)
	rec := httptest.NewRecorder()

	h.Update(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}

	var response map[string]any
	json.Unmarshal(rec.Body.Bytes(), &response)

	// Name should remain unchanged
	if response["name"] != "original name" {
		t.Errorf("expected name to remain 'original name', got %v", response["name"])
	}
	if response["criticality"] != "low" {
		t.Errorf("expected criticality 'low', got %v", response["criticality"])
	}
}

func TestAssetHandler_Delete_Success(t *testing.T) {
	h := newTestHandler()

	// Create asset
	createBody := map[string]any{
		"name":        "To Delete",
		"type":        "host",
		"criticality": "low",
	}
	jsonBody, _ := json.Marshal(createBody)
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader(jsonBody))
	createReq.Header.Set("Content-Type", "application/json")
	createReq = withTenantContext(createReq)
	createRec := httptest.NewRecorder()
	h.Create(createRec, createReq)

	var created map[string]any
	json.Unmarshal(createRec.Body.Bytes(), &created)
	assetID := created["id"].(string)

	// Delete asset
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/tenants/test-team/assets/"+assetID, nil)
	req.SetPathValue("id", assetID)
	req = withTenantContext(req)
	rec := httptest.NewRecorder()

	h.Delete(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Errorf("expected status 204, got %d", rec.Code)
	}
}

func TestAssetHandler_List_Success(t *testing.T) {
	h := newTestHandler()

	// Create some assets
	for i := 0; i < 3; i++ {
		createBody := map[string]any{
			"name":        "Asset " + string(rune('A'+i)),
			"type":        "host",
			"criticality": "high",
		}
		jsonBody, _ := json.Marshal(createBody)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader(jsonBody))
		req.Header.Set("Content-Type", "application/json")
		req = withTenantContext(req)
		rec := httptest.NewRecorder()
		h.Create(rec, req)
	}

	// List assets
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/test-team/assets", nil)
	req = withAdminContext(req)
	rec := httptest.NewRecorder()

	h.List(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}

	var response map[string]any
	json.Unmarshal(rec.Body.Bytes(), &response)

	data := response["data"].([]any)
	if len(data) != 3 {
		t.Errorf("expected 3 assets, got %d", len(data))
	}
}

func TestAssetHandler_List_WithFilters(t *testing.T) {
	h := newTestHandler()

	// Create assets
	createBody := map[string]any{
		"name":        "Test Server",
		"type":        "host",
		"criticality": "high",
	}
	jsonBody, _ := json.Marshal(createBody)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	req = withTenantContext(req)
	rec := httptest.NewRecorder()
	h.Create(rec, req)

	// List with page parameter
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/test-team/assets?page=1&per_page=10", nil)
	listReq = withAdminContext(listReq)
	listRec := httptest.NewRecorder()

	h.List(listRec, listReq)

	if listRec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", listRec.Code)
	}
}

// A list read by a caller who is neither an administrator nor tied to a user
// (no user, no API key) is refused, never answered as an unrestricted read.
// This handler has no data-scope enforcer, so the refusal is the
// "enforcer not configured" error; with one, the caller gets 403
// (datascope.TestListActor_NonAdminFailsClosed).
func TestAssetHandler_List_CallerWithoutUserIsRefused(t *testing.T) {
	h := newTestHandler()
	body, _ := json.Marshal(map[string]any{"name": "Hidden", "type": "host", "criticality": "high"})
	req := withTenantContext(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/tenants/test-team/assets", bytes.NewReader(body)))
	h.Create(httptest.NewRecorder(), req)

	rec := httptest.NewRecorder()
	h.List(rec, withTenantContext(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/tenants/test-team/assets", nil)))
	if rec.Code < http.StatusBadRequest {
		t.Errorf("list without a user: status %d, want a refusal; body %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "Hidden") {
		t.Error("list without a user returned assets")
	}
}

// POST /assets/{id}/sync only works for repository assets. Any other type used
// to fail with a bare error the handler could not classify → 500.
func TestAssetHandler_Sync_NonRepositoryIs400(t *testing.T) {
	h := newTestHandler()
	h.SetIntegrationService(&integration.IntegrationService{})

	body, _ := json.Marshal(map[string]any{"name": "sync-host", "type": "host", "criticality": "high"})
	req := withTenantContext(httptest.NewRequest(http.MethodPost, "/api/v1/assets", bytes.NewReader(body)))
	rec := httptest.NewRecorder()
	h.Create(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	id, _ := created["id"].(string)

	req = withTenantContext(httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+id+"/sync", nil))
	req.SetPathValue("id", id)
	rec = httptest.NewRecorder()
	h.Sync(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("sync of a host asset: got %d, want 400 (%s)", rec.Code, rec.Body.String())
	}
}

func (m *HandlerMockRepository) PurgeDeleted(_ context.Context, _ time.Time, _ int) (int, error) {
	return 0, nil
}

func (m *HandlerMockRepository) GetInventoryOverview(_ context.Context, _ shared.ID, _ asset.AccessScope) ([]asset.InventoryOverviewRow, error) {
	return nil, nil
}
