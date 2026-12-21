package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Deleting an integration that owns issue links answers 409 with its own
// code, the number of links and the action that keeps them; a plain conflict
// keeps its old answer.
func TestHandleServiceError_TicketLinksIsConflictWithWayOut(t *testing.T) {
	h := &IntegrationHandler{}

	w := httptest.NewRecorder()
	h.handleServiceError(w, fmt.Errorf("delete integration: %w", &integration.TicketLinksError{Links: 3}))
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", w.Code)
	}
	var body struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "INTEGRATION_HAS_TICKET_LINKS" ||
		!strings.Contains(body.Message, "3 tracker issues") ||
		!strings.Contains(body.Message, "Disconnect and keep history") {
		t.Fatalf("body = %+v", body)
	}
	if n, _ := body.Details["ticket_links"].(float64); n != 3 {
		t.Fatalf("details = %v, want ticket_links 3", body.Details)
	}

	w = httptest.NewRecorder()
	h.handleServiceError(w, fmt.Errorf("%w: name taken", shared.ErrConflict))
	if w.Code != http.StatusConflict || strings.Contains(w.Body.String(), "INTEGRATION_HAS_TICKET_LINKS") {
		t.Fatalf("plain conflict = %d %s", w.Code, w.Body.String())
	}
}
