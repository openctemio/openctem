package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type oneProvider struct {
	identityprovider.Repository
	ip *identityprovider.IdentityProvider
}

func (r oneProvider) GetByID(_ context.Context, tenantID, id string) (*identityprovider.IdentityProvider, error) {
	if r.ip.TenantID() == tenantID && r.ip.ID() == id {
		return r.ip, nil
	}
	return nil, identityprovider.ErrNotFound
}

func (r oneProvider) Update(context.Context, *identityprovider.IdentityProvider) error { return nil }

// Refusals say what to do: 400, never a server error, and no request leaves
// for text that is not a domain.
func TestSSODirectoryHandler(t *testing.T) {
	tenantID, dir := shared.NewID(), "aaaaaaaa-1111-2222-3333-444444444444"
	ip := identityprovider.New(shared.NewID().String(), tenantID.String(), identityprovider.ProviderEntraID, "Entra", "c", "enc")
	ip.SetTenantIdentifier(dir)
	svc := auth.NewSSOService(oneProvider{ip: ip}, nil, nil, nil, nil, crypto.NewNoOpEncryptor(),
		config.AuthConfig{JWTSecret: "0123456789abcdef0123456789abcdef"}, logger.NewNop())
	h := NewSSOHandler(svc, logger.NewNop())

	call := func(f http.HandlerFunc, org shared.ID, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/x", strings.NewReader(body))
		r.SetPathValue("id", ip.ID())
		r = r.WithContext(context.WithValue(r.Context(), middleware.TenantIDKey, org.String()))
		w := httptest.NewRecorder()
		f(w, r)
		return w
	}
	for _, domain := range []string{"common", "https://example.com", "10.0.0.1", ""} {
		if w := call(h.LookupDirectory, tenantID, `{"domain":"`+domain+`"}`); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "domain name") {
			t.Errorf("%q: %d %s", domain, w.Code, w.Body.String())
		}
	}
	if w := call(h.UpdateProvider, tenantID, `{"directory_domain":"not a domain"}`); w.Code != http.StatusBadRequest {
		t.Errorf("update with a bad domain: %d", w.Code)
	}
	if w := call(h.UpdateProvider, shared.NewID(), `{"directory_domain":"example.com"}`); w.Code != http.StatusNotFound {
		t.Errorf("another organization's provider: %d, want 404", w.Code)
	}
	w := call(h.UpdateProvider, tenantID, `{"tenant_identifier":"bbbbbbbb-1111-2222-3333-444444444444"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "client secret again") {
		t.Errorf("another directory without the secret: %d %s", w.Code, w.Body.String())
	}
}
