package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func importKey() (*apikeydom.APIKey, shared.ID) {
	k, tenantID, _ := userKey(apikeydom.ImportScopes()...)
	g := shared.NewID()
	k.SetImportAccess(&g, "ctis")
	return k, tenantID
}

// An import-only key is served on the upload route and its result only;
// every other route, reads included, answers 403, and the tenant is the
// key's.
func TestOrJWT_ImportOnlyKey(t *testing.T) {
	k, tenantID := importKey()
	h := newRESTHarness(&fakeAuthenticator{key: k})
	bearer := map[string]string{"Authorization": "Bearer oct_import"}
	const id = "0196a3c4-1b2c-7d3e-8f40-123456789abc"

	for _, c := range []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, "/api/v1/findings/imports/", http.StatusOK},
		{http.MethodGet, "/api/v1/findings/imports/" + id + "/result", http.StatusOK},
		{http.MethodGet, "/api/v1/findings", http.StatusForbidden},
		{http.MethodGet, "/api/v1/assets", http.StatusForbidden},
		{http.MethodGet, "/api/v1/findings/imports", http.StatusForbidden},
		{http.MethodPost, "/api/v1/assets", http.StatusForbidden},
		{http.MethodPatch, "/api/v1/findings/" + id, http.StatusForbidden},
		{http.MethodDelete, "/api/v1/findings/" + id, http.StatusForbidden},
		{http.MethodPut, "/api/v1/settings", http.StatusForbidden},
		{http.MethodGet, "/api/v1/api-keys", http.StatusForbidden}, // denied prefix
	} {
		if code := h.serve(c.method, c.path, bearer); code != c.want {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, code, c.want)
		}
		if c.want == http.StatusOK && h.seenTen != tenantID.String() {
			t.Errorf("%s %s: tenant %q, want the key's %s", c.method, c.path, h.seenTen, tenantID)
		}
	}
	// The JWT path never runs for a key request.
	if h.jwtCalled {
		t.Error("JWT path ran for a key request")
	}
}

// A read key keeps today's behavior: reads yes, the upload no.
func TestOrJWT_ReadKeyStillRefusesUploads(t *testing.T) {
	k, _, _ := userKey("findings:read")
	h := newRESTHarness(&fakeAuthenticator{key: k})
	bearer := map[string]string{"Authorization": "Bearer oct_read"}
	if code := h.serve(http.MethodPost, "/api/v1/findings/imports/", bearer); code != http.StatusForbidden {
		t.Errorf("read key upload = %d, want 403", code)
	}
	if code := h.serve(http.MethodGet, "/api/v1/findings", bearer); code != http.StatusOK {
		t.Errorf("read key read = %d, want 200", code)
	}
}

// The context carries the import limits and the key's name.
func TestOrJWT_ImportKeyContext(t *testing.T) {
	k, _ := importKey()
	var got *APIKeyImport
	var name string
	jwt := func(next http.Handler) http.Handler { return next }
	handler := NewAPIKeyAuth(&fakeAuthenticator{key: k}, logger.NewNop()).OrJWT(jwt)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, name = GetAPIKeyImport(r.Context()), GetAPIKeyName(r.Context())
	}))
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/findings/imports", nil)
	req.Header.Set("Authorization", "Bearer oct_import")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if got == nil || got.Format != "ctis" || got.AssetGroupID != k.ImportAssetGroupID().String() || name != k.Name() {
		t.Fatalf("import limits %+v name %q", got, name)
	}
}

// The MCP endpoint (read tools) refuses an import-only key.
func TestAPIKeyAuth_MCPRefusesImportKey(t *testing.T) {
	k, _ := importKey()
	ran := false
	h := NewAPIKeyAuth(&fakeAuthenticator{key: k}, logger.NewNop()).Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true }))
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer oct_import")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || ran {
		t.Fatalf("MCP with an import key: %d (ran %v), want 403", rec.Code, ran)
	}
}
