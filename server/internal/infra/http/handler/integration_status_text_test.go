package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	integrationapp "github.com/openctemio/openctem/server/internal/app/integration"
)

// Rows written before failures were stored as codes hold the upstream error
// text; a read cleans it like an error response.
func TestPublicStatusText(t *testing.T) {
	old := "Connection test failed: integration 99999999-9999-4999-8999-999999999999 has no credentials"
	if got := publicStatusText(old); strings.Contains(got, "99999999") {
		t.Fatalf("id kept: %q", got)
	}
	if got := publicStatusText("Connection test failed: Get \"https://jira.internal\": dial tcp 10.1.2.3:443: i/o timeout"); strings.Contains(got, "10.1.2.3") || strings.Contains(got, "dial") {
		t.Fatalf("network text kept: %q", got)
	}
	if publicStatusText("") != "" {
		t.Fatal("empty stays empty")
	}
	if got := publicStatusText("The service refused the credentials."); got != "The service refused the credentials." {
		t.Fatalf("a safe sentence is kept, got %q", got)
	}
}

// A missing Azure DevOps organization is a 400 that says what to add, not a 500.
func TestHandleServiceError_MissingAzureOrganizationIs400(t *testing.T) {
	h := &IntegrationHandler{}
	rec := httptest.NewRecorder()
	h.handleServiceError(rec, fmt.Errorf("sync: %w", integrationapp.ErrSCMOrganizationRequired))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Azure DevOps organization") {
		t.Fatalf("no fix named: %s", rec.Body.String())
	}
}
