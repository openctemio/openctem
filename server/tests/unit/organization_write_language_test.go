package unit

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"

	audit "github.com/openctemio/openctem/server/internal/app/audit"
)

// Only a request that names a language marks it as chosen.
func TestTenantSvc_UpdateGeneralSettings_LanguageChosen(t *testing.T) {
	svc, repo := newTestTenantService()
	id := seedTenant(repo, "Team", "team-slug").ID().String()

	result, err := svc.UpdateGeneralSettings(context.Background(), id,
		tenantapp.UpdateGeneralSettingsInput{Timezone: strPtr("Asia/Ho_Chi_Minh")}, audit.AuditContext{})
	require.NoError(t, err)
	assert.False(t, result.General.LanguageChosen, "saving the time zone chose a language")

	result, err = svc.UpdateGeneralSettings(context.Background(), id,
		tenantapp.UpdateGeneralSettingsInput{Language: strPtr("en")}, audit.AuditContext{})
	require.NoError(t, err)
	assert.True(t, result.General.LanguageChosen)
	assert.Equal(t, "en", result.General.WriteLanguage())
}

// The caller cannot send the mark, and the answer says what is written.
func TestTenantHandler_GeneralSettings_LanguageMark(t *testing.T) {
	repo := newMockTenantRepo()
	tn, tenantID := createTenantWithSettings(repo)
	h := newTenantHandlerForScoring(repo)
	patch := func(body string) string {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPatch, "/api/v1/tenants/test-org/settings/general", bytes.NewBufferString(body))
		rr := httptest.NewRecorder()
		h.UpdateGeneralSettings(rr, withTeamContext(req, tenantID))
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		return rr.Body.String()
	}

	got := patch(`{"timezone":"UTC","language_chosen":true}`)
	assert.False(t, tn.TypedSettings().General.LanguageChosen, "the caller set the mark")
	assert.NotContains(t, got, "write_language")

	got = patch(`{"language":"vi"}`)
	assert.True(t, tn.TypedSettings().General.LanguageChosen)
	assert.Contains(t, got, `"write_language":"vi"`)
}
