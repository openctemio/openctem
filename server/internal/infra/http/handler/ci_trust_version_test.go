package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// trustVersionFake holds one tenant's configuration at a version and
// refuses a change naming another version, like the service.
type trustVersionFake struct {
	CIAdminService
	cfg cirun.TrustConfig
	got *time.Time
}

func (f *trustVersionFake) GetTrustConfig(_ context.Context, tenantID, id shared.ID) (*cirun.TrustConfig, error) {
	if tenantID != f.cfg.TenantID || id != f.cfg.ID {
		return nil, cirun.ErrTrustConfigNotFound
	}
	c := f.cfg
	return &c, nil
}

func (f *trustVersionFake) UpdateTrustConfig(ctx context.Context, tenantID, id shared.ID, in cirunapp.TrustConfigInput, _ cirunapp.Actor) (*cirun.TrustConfig, error) {
	f.got = in.ExpectedUpdatedAt
	if _, err := f.GetTrustConfig(ctx, tenantID, id); err != nil {
		return nil, err
	}
	if in.ExpectedUpdatedAt != nil && !in.ExpectedUpdatedAt.Equal(f.cfg.UpdatedAt) {
		return nil, cirun.ErrTrustConfigChanged
	}
	f.cfg.Name = in.Name
	f.cfg.UpdatedAt = f.cfg.UpdatedAt.Add(time.Microsecond)
	c := f.cfg
	return &c, nil
}

func newTrustVersionFake() *trustVersionFake {
	return &trustVersionFake{cfg: cirun.TrustConfig{ID: shared.NewID(), TenantID: shared.NewID(), Name: "current",
		Provider: cirun.ProviderGitLab, Issuer: "https://gitlab.example.com", Rules: cirun.Rules{Owners: []string{"acme"}},
		Enabled: true, UpdatedAt: time.Date(2026, 12, 4, 7, 0, 0, 123456000, time.UTC)}}
}

func putTrust(h *CIAdminHandler, tenant, id shared.ID, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := tenantRequest(http.MethodPut, "/api/v1/ci/trust-configs/"+id.String(), body, tenant)
	r.SetPathValue("id", id.String())
	h.UpdateTrustConfig(w, r)
	return w
}

// A change from a stale version is a 409 carrying the current configuration;
// the version read from a response (microseconds, RFC 3339) round-trips.
func TestCITrustConfig_StaleVersionConflict(t *testing.T) {
	f := newTrustVersionFake()
	h := NewCIAdminHandler(f, assetScope{}, logger.NewNop())
	stale := `{"name":"mine","provider":"gitlab","rules":{"owners":["acme"]},"expected_updated_at":"2026-12-04T06:59:00Z"}`
	w := putTrust(h, f.cfg.TenantID, f.cfg.ID, stale)
	if w.Code != http.StatusConflict {
		t.Fatalf("stale change = %d %s, want 409", w.Code, w.Body.String())
	}
	var out struct {
		Message string                      `json:"message"`
		Details CITrustConfigChangedDetails `json:"details"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Details.Reason != "changed" || out.Details.Current.Name != "current" || out.Details.Current.ID != f.cfg.ID.String() {
		t.Fatalf("409 details = %+v", out.Details)
	}
	if f.cfg.Name != "current" {
		t.Fatal("stale change applied")
	}

	// The version as served round-trips and the change applies.
	cur, _ := json.Marshal(out.Details.Current.UpdatedAt)
	w = putTrust(h, f.cfg.TenantID, f.cfg.ID,
		`{"name":"mine","provider":"gitlab","rules":{"owners":["acme"]},"expected_updated_at":`+string(cur)+`}`)
	if w.Code != http.StatusOK || f.cfg.Name != "mine" {
		t.Fatalf("current-version change = %d %s", w.Code, w.Body.String())
	}

	// Omitted: no expected version reaches the service.
	w = putTrust(h, f.cfg.TenantID, f.cfg.ID, `{"name":"again","provider":"gitlab","rules":{"owners":["acme"]}}`)
	if w.Code != http.StatusOK || f.got != nil {
		t.Fatalf("change without a version = %d, expected %v", w.Code, f.got)
	}
}

// Another tenant gets 404, never a 409 with the configuration in it.
func TestCITrustConfig_VersionConflictCrossTenant(t *testing.T) {
	f := newTrustVersionFake()
	h := NewCIAdminHandler(f, assetScope{}, logger.NewNop())
	w := putTrust(h, shared.NewID(), f.cfg.ID,
		`{"name":"x","provider":"gitlab","rules":{"owners":["acme"]},"expected_updated_at":"2026-12-04T06:59:00Z"}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant = %d %s, want 404", w.Code, w.Body.String())
	}
}
