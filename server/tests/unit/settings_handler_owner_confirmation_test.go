package unit

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// withSessionOrganization sets the organization as the routes without one in
// their address carry it: in the session, not as the team of the address.
func withSessionOrganization(req *http.Request, tenantID shared.ID) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), middleware.TenantIDKey, tenantID.String()))
}

func putOwnerConfirmation(t *testing.T, repo *mockTenantRepo, tenantID shared.ID, body string) *httptest.ResponseRecorder {
	t.Helper()
	h := newTenantHandlerForScoring(repo)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/api/v1/organization/settings/owner-confirmation", bytes.NewBufferString(body))
	req = withSessionOrganization(req, tenantID)
	rec := httptest.NewRecorder()
	h.UpdateOwnerConfirmationSettings(rec, req)
	return rec
}

func getOwnerConfirmation(t *testing.T, repo *mockTenantRepo, tenantID shared.ID) *httptest.ResponseRecorder {
	t.Helper()
	h := newTenantHandlerForScoring(repo)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/organization/settings/owner-confirmation", nil)
	req = withSessionOrganization(req, tenantID)
	rec := httptest.NewRecorder()
	h.GetOwnerConfirmationSettings(rec, req)
	return rec
}

func TestOwnerConfirmationHandler_DefaultIsOn(t *testing.T) {
	repo := newMockTenantRepo()
	_, tenantID := createTenantWithSettings(repo)
	rec := getOwnerConfirmation(t, repo, tenantID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{}`, rec.Body.String(), "the zero value is the default: on, every 180 days")
}

func TestOwnerConfirmationHandler_UpdateStoresOnlyOwnTenant(t *testing.T) {
	repo := newMockTenantRepo()
	_, tenantA := createTenantWithSettings(repo)
	tb, err := tenant.NewTenant("Other Org", "other-org", "user-2")
	require.NoError(t, err)
	require.NoError(t, tb.UpdateSettings(tenant.DefaultSettings()))
	repo.tenants[tb.ID().String()] = tb

	rec := putOwnerConfirmation(t, repo, tenantA, `{"disabled": true, "interval_days": 90}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	got := repo.tenants[tenantA.String()].TypedSettings().OwnerConfirmation
	require.True(t, got.Disabled)
	require.Equal(t, 90, got.IntervalDays)
	// Tenant B is untouched: the tenant comes from the principal only.
	other := repo.tenants[tb.ID().String()].TypedSettings().OwnerConfirmation
	require.False(t, other.Disabled)
	require.Zero(t, other.IntervalDays)
	// Tenant B reads its own policy, not A's.
	require.JSONEq(t, `{}`, getOwnerConfirmation(t, repo, tb.ID()).Body.String())
}

func TestOwnerConfirmationHandler_RefusesBadBodies(t *testing.T) {
	for name, body := range map[string]string{
		"interval too short": `{"interval_days": 5}`,
		"interval too long":  `{"interval_days": 5000}`,
		"unknown field":      `{"interval": 90}`,
		"not json":           `nope`,
	} {
		t.Run(name, func(t *testing.T) {
			repo := newMockTenantRepo()
			_, tenantID := createTenantWithSettings(repo)
			rec := putOwnerConfirmation(t, repo, tenantID, body)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			require.Zero(t, repo.tenants[tenantID.String()].TypedSettings().OwnerConfirmation.IntervalDays)
		})
	}
}

func TestOwnerConfirmationHandler_NoTenantContext(t *testing.T) {
	repo := newMockTenantRepo()
	h := newTenantHandlerForScoring(repo)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/x", bytes.NewBufferString(`{}`))
	rec := httptest.NewRecorder()
	h.UpdateOwnerConfirmationSettings(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}
