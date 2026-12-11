package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Creating a campaign epic with no Jira connected is a 400 with its own code,
// so the console words it ("Connect Jira first") and offers the fix, instead
// of showing the wrapped server sentence.
func TestCampaignHandleError_NoTicketingIntegrationHasACode(t *testing.T) {
	h := &RemediationCampaignHandler{logger: logger.NewNop()}
	rec := httptest.NewRecorder()
	h.handleError(rec, fmt.Errorf("create campaign epic: %w", appjira.ErrNoTicketingIntegration))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "NO_TICKETING_INTEGRATION" {
		t.Fatalf("code = %q, want NO_TICKETING_INTEGRATION (body %s)", body.Code, rec.Body.String())
	}
}
