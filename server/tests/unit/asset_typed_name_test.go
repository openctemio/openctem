package unit

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// A typed asset name must be a name of its type: the create and edit
// requests refuse it with the field named, and store nothing.

func newTypedNameHandler() (*handler.AssetHandler, *HandlerMockRepository) {
	repo := NewHandlerMockRepository()
	log := logger.NewDevelopment()
	svc := assetapp.NewAssetService(repo, log)
	svc.SetDataScope(datascope.New(tenantAssets{}, func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, log))
	return handler.NewAssetHandler(svc, validator.New(), log), repo
}

type nameRefusalBody struct {
	Code    string `json:"code"`
	Details []struct {
		Field   string `json:"field"`
		Message string `json:"message"`
		Reason  string `json:"reason"`
	} `json:"details"`
}

func postAsset(h *handler.AssetHandler, body map[string]any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/assets", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.Create(rec, withTenantContext(req))
	return rec
}

func putAsset(h *handler.AssetHandler, id string, body map[string]any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/api/v1/assets/"+id, bytes.NewReader(raw))
	req.SetPathValue("id", id)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.Update(rec, withTenantContext(req))
	return rec
}

func TestAssetHandler_Create_RefusesANameThatIsNotOfItsType(t *testing.T) {
	tests := []struct {
		name, typ, subType, reason string
	}{
		{"not a domain !!", "domain", "", "not_a_host_name"},
		{"example.com!!", "subdomain", "", "not_a_host_name"},
		{"999.1.2.3 nonsense", "ip_address", "", "not_an_ip_address"},
		{"not a url", "website", "", "not_a_url"},
		{"not a url", "application", "website", "not_a_url"},
		{"not a url", "http_service", "", "not_a_url"},
		{"192.0.2.10", "open_port", "", "not_a_port"},
		{"10.0.0.0/33", "network", "", "not_a_cidr"},
	}
	for _, tt := range tests {
		t.Run(tt.typ+"/"+tt.name, func(t *testing.T) {
			h, repo := newTypedNameHandler()
			body := map[string]any{"name": tt.name, "type": tt.typ, "criticality": "medium"}
			if tt.subType != "" {
				body["sub_type"] = tt.subType
			}
			rec := postAsset(h, body)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422: %s", rec.Code, rec.Body.String())
			}
			var got nameRefusalBody
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("body: %v", err)
			}
			if got.Code != "VALIDATION_FAILED" || len(got.Details) != 1 ||
				got.Details[0].Field != "name" || got.Details[0].Reason != tt.reason || got.Details[0].Message == "" {
				t.Errorf("answer = %s, want the name field with reason %s", rec.Body.String(), tt.reason)
			}
			if len(repo.assets) != 0 {
				t.Errorf("a refused create stored %d assets", len(repo.assets))
			}
		})
	}
}

func TestAssetHandler_Create_KeepsAcceptingTypedAndFreeNames(t *testing.T) {
	tests := []struct {
		name, typ, stored string
	}{
		{"HTTPS://Shop.Example.com/", "domain", "shop.example.com"},
		{"192.0.2.10/32", "ip_address", "192.0.2.10"},
		{"https://App.Example.com/login/", "website", "https://app.example.com/login"},
		{"10.1.2.3/8", "network", "10.0.0.0/8"},
		{"Bob's Laptop", "host", "bob's laptop"},
	}
	for _, tt := range tests {
		t.Run(tt.typ+"/"+tt.name, func(t *testing.T) {
			h, _ := newTypedNameHandler()
			rec := postAsset(h, map[string]any{"name": tt.name, "type": tt.typ, "criticality": "medium"})
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
			}
			var created map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &created)
			if created["name"] != tt.stored {
				t.Errorf("stored name = %v, want %q", created["name"], tt.stored)
			}
		})
	}
}

func TestAssetHandler_Update_RefusesARenameThatIsNotOfItsType(t *testing.T) {
	h, repo := newTypedNameHandler()
	rec := postAsset(h, map[string]any{"name": "shop.example.com", "type": "domain", "criticality": "medium"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	id, _ := created["id"].(string)

	rec = putAsset(h, id, map[string]any{"name": "not a domain !!", "description": "changed"})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rename status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	var got nameRefusalBody
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if len(got.Details) != 1 || got.Details[0].Field != "name" || got.Details[0].Reason != "not_a_host_name" {
		t.Errorf("answer = %s, want the name field refused", rec.Body.String())
	}
	if a := repo.assets[id]; a == nil || a.Name() != "shop.example.com" || a.Description() == "changed" {
		t.Errorf("a refused rename changed the asset")
	}

	rec = putAsset(h, id, map[string]any{"name": "store.example.com"})
	if rec.Code != http.StatusOK {
		t.Fatalf("valid rename status = %d: %s", rec.Code, rec.Body.String())
	}
}

// An asset a scanner reported under a name that is not of its type stays
// editable: sending its own name back with an edit is not a rename.
func TestAssetHandler_Update_KeepsAReportedNameEditable(t *testing.T) {
	h, repo := newTypedNameHandler()
	reported, err := asset.NewAsset("legacy name !!", asset.AssetTypeDomain, asset.CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	reported.SetTenantID(testTenantID)
	if err := repo.Create(context.Background(), reported); err != nil {
		t.Fatal(err)
	}
	id := reported.ID().String()

	rec := putAsset(h, id, map[string]any{"name": reported.Name(), "description": "owned by the web team"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if a := repo.assets[id]; a == nil || a.Name() != reported.Name() || a.Description() != "owned by the web team" {
		t.Errorf("the edit was not applied or the name changed")
	}
}
